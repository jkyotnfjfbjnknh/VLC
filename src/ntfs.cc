// VLC-PS5 - NTFS drives the console does not mount, read through a root helper payload.
// Copyright (C) 2026 BlackBearReloaded
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ported from Mediathek (helper/mt-disk.c wire protocol, src/media/ntfs_volume.* and
// src/platform/ps5/disk_helper.cpp). The console mounts exFAT/FAT32 USB drives itself, but an
// NTFS drive only shows up as a raw disk a root payload can open. This talks to that payload
// (port 9791, same block protocol as Mediathek's mt-disk.c) and parses NTFS read-only.
//
// No exceptions or RTTI: the console build uses -fno-exceptions -fno-rtti. Every open file gets
// its own helper connection and its own mounted volume, so scan, thumbnails and playback never
// share mutable state.
#include "ntfs.h"
#include "platform.h"

#if defined(__has_include)
#  if __has_include(<vlc/vlc.h>)
#    include <vlc/vlc.h>
#    define NTFS_HAVE_VLC 1
#  endif
#endif

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <string_view>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

namespace ntfs_impl
{

// ---- Types and constants the inserted NtfsVolume implementation relies on. ----

// A raw disk takes sector-aligned reads only; 4 KiB suits both 512-byte and 4 KiB sectors and
// matches the helper's buffer contract (one extra block past kMaxBlockRead).
inline constexpr std::uint32_t kBlockAlign = 4096;
inline constexpr std::uint32_t kMaxBlockRead = 1u << 20;

class BlockDevice
{
  public:
    virtual ~BlockDevice() = default;
    // `size` bytes at `offset`, both multiples of kBlockAlign, size at most kMaxBlockRead. The
    // bytes read (fewer at the end of the disk, 0 past it), or a negative errno.
    virtual int read(std::uint64_t offset, std::uint8_t *buffer, std::uint32_t size) = 0;
};

// Where an NTFS volume starts on a disk, and its path suffix: "" for the whole disk
// ("ntfs://da0/..."), "p1" for the first partition ("ntfs://da0p1/...").
struct NtfsSpot
{
    std::string suffix;
    std::uint64_t offset = 0; // in bytes
};

// Why a file cannot be read.
enum class NtfsRefusal
{
    none,
    compressed,
    encrypted,
    too_fragmented,
    damaged,
};

struct NtfsEntry
{
    std::string name; // UTF-8
    bool folder = false;
    std::uint64_t size = 0;
    std::int64_t mtime = 0;
    std::uint64_t record = 0;
    NtfsRefusal refusal = NtfsRefusal::none;
};

// The caps on what a disk may claim.
inline constexpr std::size_t kMaxNtfsRuns = 65536;
inline constexpr std::size_t kMaxNtfsEntries = 100000;
inline constexpr int kMaxNtfsDepth = 32;
inline constexpr std::uint32_t kMaxNtfsAttributeList = 1u << 20;

class NtfsVolume
{
  public:
    NtfsVolume();
    ~NtfsVolume();
    NtfsVolume(const NtfsVolume &) = delete;
    NtfsVolume &operator=(const NtfsVolume &) = delete;

    bool mount(BlockDevice *disk, std::uint64_t offset);
    const std::string &label() const;

    bool find(std::string_view path, NtfsEntry *out, std::string *spelled = nullptr);
    bool list(std::uint64_t folder, std::vector<NtfsEntry> *out, bool details = true);
    NtfsRefusal refusal(std::uint64_t record);

    static constexpr std::uint64_t kRootRecord = 5;

  private:
    friend class NtfsFile;
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class NtfsFile
{
  public:
    NtfsFile();
    ~NtfsFile();
    NtfsFile(const NtfsFile &) = delete;
    NtfsFile &operator=(const NtfsFile &) = delete;

    bool open(NtfsVolume *volume, std::uint64_t record);
    std::uint64_t size() const;
    int read(std::uint64_t at, std::uint8_t *buffer, std::uint32_t size);

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

std::vector<NtfsSpot> find_ntfs_volumes(BlockDevice &disk);

// ---- NTFS volume reader, transplanted verbatim from Mediathek src/media/ntfs_volume.cpp
// (Copyright (C) 2026 BlackBearReloaded, SPDX-License-Identifier: GPL-3.0-or-later), itself
// ported from EVO Player's reader (src/evo_ntfs.c, github.com/sainsaji/EVO-PLAYER-PS5, by
// sainsaji, GPL-3.0-or-later). Only the include and the namespace wrapper were changed.

namespace
{

constexpr std::uint32_t kStandardInformation = 0x10;
constexpr std::uint32_t kAttributeList = 0x20;
constexpr std::uint32_t kVolumeName = 0x60;
constexpr std::uint32_t kData = 0x80;
constexpr std::uint32_t kIndexRoot = 0x90;
constexpr std::uint32_t kIndexAllocation = 0xA0;
constexpr std::uint32_t kEnd = 0xFFFFFFFFu;

constexpr std::uint16_t kCompressedFlag = 0x0001;
constexpr std::uint16_t kEncryptedFlag = 0x4000;
constexpr std::uint32_t kDirectoryFlag = 0x10000000u;
constexpr std::uint64_t kReferenceMask = 0x0000FFFFFFFFFFFFull;
constexpr std::uint64_t kVolumeRecord = 3;
constexpr std::uint64_t kUpcaseRecord = 10;
constexpr std::uint32_t kSector = 512;
constexpr std::uint32_t kMaxRecordSize = 4096;
constexpr std::uint32_t kMaxIndexBlock = 65536;
constexpr std::size_t kUpcaseEntries = 65536;
// A folder's records are read in one go of this much: the records of one folder's files were
// mostly written together, so one read through the helper serves dozens of them.
constexpr std::uint32_t kRecordReadAhead = 64u << 10;
// 100-nanosecond steps from 1601 to 1970.
constexpr std::uint64_t kNtEpochSeconds = 11644473600ull;
constexpr char16_t kI30[] = u"$I30";

std::uint16_t u16(const std::uint8_t *p)
{
    return static_cast<std::uint16_t>(p[0] | p[1] << 8);
}
std::uint32_t u32(const std::uint8_t *p)
{
    return static_cast<std::uint32_t>(p[0]) | static_cast<std::uint32_t>(p[1]) << 8 |
           static_cast<std::uint32_t>(p[2]) << 16 | static_cast<std::uint32_t>(p[3]) << 24;
}
std::uint64_t u64(const std::uint8_t *p)
{
    return static_cast<std::uint64_t>(u32(p)) | static_cast<std::uint64_t>(u32(p + 4)) << 32;
}

bool power_of_two(std::uint64_t x)
{
    return x != 0 && (x & (x - 1)) == 0;
}

std::int64_t unix_time(std::uint64_t nt)
{
    const std::uint64_t seconds = nt / 10000000ull;
    return seconds > kNtEpochSeconds ? static_cast<std::int64_t>(seconds - kNtEpochSeconds) : 0;
}

void append_utf8(std::string *out, std::uint32_t c)
{
    if (c < 0x80)
    {
        out->push_back(static_cast<char>(c));
    }
    else if (c < 0x800)
    {
        out->push_back(static_cast<char>(0xC0 | c >> 6));
        out->push_back(static_cast<char>(0x80 | (c & 0x3F)));
    }
    else if (c < 0x10000)
    {
        out->push_back(static_cast<char>(0xE0 | c >> 12));
        out->push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3F)));
        out->push_back(static_cast<char>(0x80 | (c & 0x3F)));
    }
    else
    {
        out->push_back(static_cast<char>(0xF0 | c >> 18));
        out->push_back(static_cast<char>(0x80 | ((c >> 12) & 0x3F)));
        out->push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3F)));
        out->push_back(static_cast<char>(0x80 | (c & 0x3F)));
    }
}

std::string utf8_of(const std::u16string &units)
{
    std::string out;
    for (std::size_t i = 0; i < units.size(); ++i)
    {
        std::uint32_t c = units[i];
        if (c >= 0xD800 && c <= 0xDBFF && i + 1 < units.size() && units[i + 1] >= 0xDC00 &&
            units[i + 1] <= 0xDFFF)
        {
            c = 0x10000 + ((c - 0xD800) << 10) + (units[i + 1] - 0xDC00u);
            ++i;
        }
        append_utf8(&out, c);
    }
    return out;
}

// False for bytes that are not UTF-8.
bool utf16_of(std::string_view text, std::u16string *out)
{
    out->clear();
    std::size_t i = 0;
    while (i < text.size())
    {
        const auto byte = [&](std::size_t at) { return static_cast<unsigned char>(text[at]); };
        const unsigned char lead = byte(i);
        std::uint32_t c = 0;
        std::size_t more = 0;
        if (lead < 0x80)
            c = lead;
        else if ((lead & 0xE0) == 0xC0)
            c = lead & 0x1Fu, more = 1;
        else if ((lead & 0xF0) == 0xE0)
            c = lead & 0x0Fu, more = 2;
        else if ((lead & 0xF8) == 0xF0)
            c = lead & 0x07u, more = 3;
        else
            return false;
        if (more > 0 && i + more >= text.size())
            return false;
        for (std::size_t k = 1; k <= more; ++k)
        {
            if ((byte(i + k) & 0xC0) != 0x80)
                return false;
            c = c << 6 | (byte(i + k) & 0x3Fu);
        }
        i += more + 1;
        if (c >= 0x10000)
        {
            c -= 0x10000;
            out->push_back(static_cast<char16_t>(0xD800 + (c >> 10)));
            out->push_back(static_cast<char16_t>(0xDC00 + (c & 0x3FF)));
        }
        else
        {
            out->push_back(static_cast<char16_t>(c));
        }
    }
    return true;
}

// Reads a disk in aligned blocks through one buffer, and keeps what it read last: the records of
// a folder's files lie together, and so do the pieces of a film read in order.
class Reader
{
  public:
    explicit Reader(BlockDevice *disk) : disk_(disk)
    {
    }

    // `size` bytes at byte `at` of the disk, any alignment; at least `fetch` bytes are asked for
    // when the disk must be read. Past the end of the disk reads zeros.
    bool read(std::uint64_t at, std::uint8_t *out, std::size_t size,
              std::uint32_t fetch = kBlockAlign)
    {
        if (buffer_.empty())
            buffer_.resize(kMaxBlockRead);
        while (size > 0)
        {
            if (at >= cached_at_ && at < cached_at_ + cached_size_)
            {
                const std::size_t take =
                    std::min<std::uint64_t>(size, cached_at_ + cached_size_ - at);
                std::memcpy(out, buffer_.data() + (at - cached_at_), take);
                out += take;
                at += take;
                size -= take;
                continue;
            }
            const std::uint64_t start = at & ~static_cast<std::uint64_t>(kBlockAlign - 1);
            const std::uint64_t wanted = std::max<std::uint64_t>(at - start + size, fetch);
            const auto ask = static_cast<std::uint32_t>(std::min<std::uint64_t>(
                (wanted + kBlockAlign - 1) & ~std::uint64_t{kBlockAlign - 1}, kMaxBlockRead));
            const int got = disk_->read(start, buffer_.data(), ask);
            if (got < 0 || static_cast<std::uint32_t>(got) > ask)
            {
                cached_size_ = 0;
                return false;
            }
            std::memset(buffer_.data() + got, 0, ask - static_cast<std::uint32_t>(got));
            cached_at_ = start;
            cached_size_ = ask;
        }
        return true;
    }

  private:
    BlockDevice *disk_;
    std::vector<std::uint8_t> buffer_;
    std::uint64_t cached_at_ = 0;
    std::uint64_t cached_size_ = 0;
};

struct Geometry
{
    std::uint32_t cluster = 0;
    std::uint32_t record_size = 0;
    std::uint64_t mft_cluster = 0;
    std::uint64_t clusters = 0;
};

// The NTFS boot sector at byte `base` of the disk.
bool read_boot(BlockDevice &disk, std::uint64_t base, Geometry *out)
{
    std::uint8_t block[kBlockAlign];
    const std::uint64_t start = base & ~static_cast<std::uint64_t>(kBlockAlign - 1);
    if (base - start + kSector > kBlockAlign)
        return false;
    const int got = disk.read(start, block, kBlockAlign);
    if (got < static_cast<int>(base - start + kSector))
        return false;
    const std::uint8_t *b = block + (base - start);
    if (std::memcmp(b + 3, "NTFS    ", 8) != 0 || b[510] != 0x55 || b[511] != 0xAA)
        return false;
    const std::uint32_t sector = u16(b + 0x0B);
    const std::uint8_t per_cluster = b[0x0D];
    const std::uint32_t sectors = per_cluster > 0x80 ? 1u << (256 - per_cluster) : per_cluster;
    const std::uint64_t cluster = static_cast<std::uint64_t>(sector) * sectors;
    if (!power_of_two(sector) || sector < 256 || sector > 4096 || !power_of_two(cluster) ||
        cluster > (2u << 20))
        return false;
    const auto per_record = static_cast<std::int8_t>(b[0x40]);
    const std::uint64_t record =
        per_record < 0 ? 1ull << -per_record : static_cast<std::uint64_t>(per_record) * cluster;
    if (!power_of_two(record) || record < kSector || record > kMaxRecordSize)
        return false;
    out->cluster = static_cast<std::uint32_t>(cluster);
    out->record_size = static_cast<std::uint32_t>(record);
    out->mft_cluster = u64(b + 0x30);
    out->clusters = u64(b + 0x28) * sector / cluster;
    return out->clusters > 0 && out->mft_cluster < out->clusters;
}

// Update-sequence fixups: the last two bytes of every sector were swapped for a sequence
// number when the record was written; a sector that does not carry it was torn.
bool fix_up(std::uint8_t *b, std::uint32_t size)
{
    const std::uint16_t at = u16(b + 4);
    const std::uint16_t count = u16(b + 6);
    if (count < 2 || static_cast<std::uint32_t>(at) + 2u * count > size)
        return false;
    const std::uint32_t stride = size / (count - 1u);
    if (stride < 256 || stride * (count - 1u) != size)
        return false;
    const std::uint16_t sequence = u16(b + at);
    for (std::uint32_t i = 1; i < count; ++i)
    {
        std::uint8_t *end = b + i * stride - 2;
        if (u16(end) != sequence)
            return false;
        std::memcpy(end, b + at + 2 * i, 2);
    }
    return true;
}

// The next attribute of a record after `a` (the first when null), or null at the end.
const std::uint8_t *next_attribute(const std::uint8_t *record, std::uint32_t size,
                                   const std::uint8_t *a)
{
    const std::size_t at =
        a == nullptr ? u16(record + 0x14) : static_cast<std::size_t>(a - record) + u32(a + 4);
    if (at + 16 > size)
        return nullptr;
    const std::uint8_t *next = record + at;
    const std::uint32_t type = u32(next);
    const std::uint32_t length = u32(next + 4);
    if (type == kEnd || length < 16 || at + length > size || (length & 7) != 0)
        return nullptr;
    return next;
}

bool name_is(const std::uint8_t *name, std::size_t units, std::u16string_view want)
{
    if (units != want.size())
        return false;
    for (std::size_t i = 0; i < units; ++i)
        if (u16(name + 2 * i) != want[i])
            return false;
    return true;
}

// An attribute's name (in a record) is `want`, empty for none.
bool attribute_named(const std::uint8_t *a, std::u16string_view want)
{
    const std::size_t units = a[9];
    const std::size_t at = u16(a + 10);
    if (at + 2 * units > u32(a + 4))
        return false;
    return name_is(a + at, units, want);
}

struct Run
{
    std::uint64_t vcn = 0;
    std::uint64_t length = 0;
    std::int64_t lcn = -1; // -1: sparse, reads as zeros
};

struct Attribute
{
    bool found = false;
    bool resident = false;
    bool too_many_runs = false;
    std::uint16_t flags = 0;
    std::vector<std::uint8_t> value; // when resident
    std::vector<Run> runs;           // when not, in VCN order
    std::uint64_t size = 0;
    std::uint64_t initialized = 0;
};

} // namespace

struct NtfsVolume::Impl
{
    explicit Impl(BlockDevice *disk, std::uint64_t at) : reader(disk), base(at)
    {
    }

    Reader reader;
    std::uint64_t base;
    Geometry geometry;
    std::vector<Run> mft;
    std::string label;
    std::vector<std::uint16_t> upcase;
    bool upcase_tried = false;

    bool read(std::uint64_t at, std::uint8_t *out, std::size_t size,
              std::uint32_t fetch = kBlockAlign)
    {
        return reader.read(base + at, out, size, fetch);
    }

    // `size` bytes at byte `at` of what the runs map. `hint` keeps the run last used, so a file
    // read in order finds its place at once.
    bool read_runs(const std::vector<Run> &runs, std::uint64_t at, std::uint8_t *out,
                   std::size_t size, std::size_t *hint, std::uint32_t fetch = kBlockAlign)
    {
        const std::uint32_t cluster = geometry.cluster;
        std::size_t h = hint != nullptr ? *hint : 0;
        while (size > 0)
        {
            const std::uint64_t vcn = at / cluster;
            if (h >= runs.size() || vcn < runs[h].vcn || vcn - runs[h].vcn >= runs[h].length)
            {
                const auto it =
                    std::upper_bound(runs.begin(), runs.end(), vcn,
                                     [](std::uint64_t v, const Run &run) { return v < run.vcn; });
                if (it == runs.begin())
                    return false;
                h = static_cast<std::size_t>(it - runs.begin()) - 1;
                if (vcn - runs[h].vcn >= runs[h].length)
                    return false;
            }
            const Run &run = runs[h];
            const std::uint64_t inside = (vcn - run.vcn) * cluster + at % cluster;
            const std::uint64_t left = run.length * cluster - inside;
            const std::size_t take = static_cast<std::size_t>(std::min<std::uint64_t>(size, left));
            if (run.lcn < 0)
                std::memset(out, 0, take);
            else if (!read(static_cast<std::uint64_t>(run.lcn) * cluster + inside, out, take,
                           fetch))
                return false;
            out += take;
            at += take;
            size -= take;
        }
        if (hint != nullptr)
            *hint = h;
        return true;
    }

    // A non-resident attribute's runs, appended to `out`. A run outside the volume makes the
    // attribute damaged.
    bool decode_runs(const std::uint8_t *a, std::uint32_t length, Attribute *out) const
    {
        std::uint64_t vcn = u64(a + 0x10);
        const std::uint16_t at = u16(a + 0x20);
        if (at >= length)
            return false;
        const std::uint8_t *p = a + at;
        const std::uint8_t *end = a + length;
        std::int64_t lcn = 0;
        while (p < end && *p != 0)
        {
            const int length_bytes = *p & 0x0F;
            const int offset_bytes = *p >> 4;
            ++p;
            if (length_bytes == 0 || length_bytes > 8 || offset_bytes > 8 ||
                p + length_bytes + offset_bytes > end)
                return false;
            std::uint64_t count = 0;
            for (int i = 0; i < length_bytes; ++i)
                count |= static_cast<std::uint64_t>(p[i]) << (8 * i);
            p += length_bytes;
            if (count == 0 || count > geometry.clusters)
                return false;
            Run run;
            run.vcn = vcn;
            run.length = count;
            if (offset_bytes > 0)
            {
                std::uint64_t delta = 0;
                for (int i = 0; i < offset_bytes; ++i)
                    delta |= static_cast<std::uint64_t>(p[i]) << (8 * i);
                if (offset_bytes < 8 && (p[offset_bytes - 1] & 0x80) != 0)
                    delta |= ~0ull << (8 * offset_bytes); // a step backwards
                lcn = static_cast<std::int64_t>(static_cast<std::uint64_t>(lcn) + delta);
                if (lcn < 0 || static_cast<std::uint64_t>(lcn) >= geometry.clusters ||
                    count > geometry.clusters - static_cast<std::uint64_t>(lcn))
                    return false;
                run.lcn = lcn;
            }
            p += offset_bytes;
            if (out->runs.size() >= kMaxNtfsRuns)
            {
                out->too_many_runs = true;
                return false;
            }
            out->runs.push_back(run);
            vcn += count;
        }
        return true;
    }

    bool merge(const std::uint8_t *a, Attribute *out) const
    {
        const std::uint32_t length = u32(a + 4);
        out->found = true;
        if (a[8] == 0) // resident
        {
            const std::uint32_t size = u32(a + 0x10);
            const std::uint16_t at = u16(a + 0x14);
            if (static_cast<std::uint64_t>(at) + size > length)
                return false;
            out->value.assign(a + at, a + at + size);
            out->resident = true;
            out->size = out->initialized = size;
            return true;
        }
        if (length < 0x40)
            return false;
        if (u64(a + 0x10) == 0) // the first piece carries the sizes
        {
            out->flags = u16(a + 0x0C);
            out->size = u64(a + 0x30);
            out->initialized = std::min(u64(a + 0x38), out->size);
        }
        return decode_runs(a, length, out);
    }

    bool read_record(std::uint64_t number, std::vector<std::uint8_t> *out)
    {
        const std::uint32_t size = geometry.record_size;
        out->resize(size);
        if (number > std::numeric_limits<std::uint64_t>::max() / size ||
            !read_runs(mft, number * size, out->data(), size, nullptr, kRecordReadAhead))
            return false;
        if (std::memcmp(out->data(), "FILE", 4) != 0 || !fix_up(out->data(), size))
            return false;
        return (u16(out->data() + 0x16) & 1) != 0; // in use
    }

    // The attribute of a record with this type and name, all its pieces, following an attribute
    // list into extension records. True when it was read (or is not there: `found` says which).
    bool load(std::uint64_t record, std::uint32_t type, std::u16string_view name, Attribute *out)
    {
        *out = Attribute{};
        std::vector<std::uint8_t> base;
        if (!read_record(record, &base))
            return false;
        const std::uint32_t size = geometry.record_size;
        const std::uint8_t *list = nullptr;
        for (const std::uint8_t *a = next_attribute(base.data(), size, nullptr); a != nullptr;
             a = next_attribute(base.data(), size, a))
            if (u32(a) == kAttributeList)
                list = a;
        if (list == nullptr)
        {
            for (const std::uint8_t *a = next_attribute(base.data(), size, nullptr); a != nullptr;
                 a = next_attribute(base.data(), size, a))
                if (u32(a) == type && attribute_named(a, name) && !merge(a, out))
                    return false;
            return true;
        }

        // The list itself: in the record, or (long) in runs of its own.
        Attribute list_attribute;
        if (!merge(list, &list_attribute))
            return false;
        std::vector<std::uint8_t> entries = std::move(list_attribute.value);
        if (!list_attribute.resident)
        {
            if (list_attribute.size == 0 || list_attribute.size > kMaxNtfsAttributeList)
                return false;
            entries.resize(static_cast<std::size_t>(list_attribute.size));
            if (!read_runs(list_attribute.runs, 0, entries.data(), entries.size(), nullptr))
                return false;
        }
        std::vector<std::uint8_t> extension;
        std::uint64_t cached = ~0ull;
        for (std::size_t at = 0; at + 0x1A <= entries.size();)
        {
            const std::uint8_t *e = entries.data() + at;
            const std::uint16_t length = u16(e + 4);
            if (length < 0x1A || at + length > entries.size())
                break;
            at += length;
            const std::size_t units = e[6];
            const std::size_t name_at = e[7];
            if (u32(e) != type || name_at + 2 * units > length ||
                !name_is(e + name_at, units, name))
                continue;
            const std::uint64_t holder = u64(e + 0x10) & kReferenceMask;
            const std::uint64_t first_vcn = u64(e + 8);
            const std::uint8_t *source = base.data();
            if (holder != record)
            {
                if (holder != cached)
                {
                    if (!read_record(holder, &extension))
                        return false;
                    cached = holder;
                }
                source = extension.data();
            }
            for (const std::uint8_t *a = next_attribute(source, size, nullptr); a != nullptr;
                 a = next_attribute(source, size, a))
            {
                if (u32(a) != type || !attribute_named(a, name))
                    continue;
                if (a[8] != 0 && u64(a + 0x10) != first_vcn)
                    continue;
                if (!merge(a, out))
                    return false;
                break;
            }
        }
        std::stable_sort(out->runs.begin(), out->runs.end(),
                         [](const Run &a, const Run &b) { return a.vcn < b.vcn; });
        return true;
    }

    std::uint16_t fold(std::uint16_t c)
    {
        if (!upcase_tried)
        {
            upcase_tried = true;
            Attribute table;
            if (load(kUpcaseRecord, kData, u"", &table) && table.found && !table.resident &&
                table.size >= kUpcaseEntries * 2)
            {
                std::vector<std::uint8_t> bytes(kUpcaseEntries * 2);
                if (read_runs(table.runs, 0, bytes.data(), bytes.size(), nullptr))
                {
                    upcase.resize(kUpcaseEntries);
                    for (std::size_t i = 0; i < kUpcaseEntries; ++i)
                        upcase[i] = u16(bytes.data() + 2 * i);
                }
            }
        }
        if (!upcase.empty())
            return upcase[c];
        return c >= 'a' && c <= 'z' ? static_cast<std::uint16_t>(c - 32) : c;
    }

    // Every name in a folder's index, in index order: `emit(file name key, its length, record)`.
    // False when the index is damaged.
    template <typename Emit> bool walk_folder(std::uint64_t folder, Emit &&emit)
    {
        Attribute root;
        if (!load(folder, kIndexRoot, kI30, &root) || !root.found || !root.resident ||
            root.value.size() < 0x20)
            return false;
        Attribute allocation;
        if (!load(folder, kIndexAllocation, kI30, &allocation))
            return false;
        const std::uint32_t block = u32(root.value.data() + 8);
        if (block < kSector || block > kMaxIndexBlock || !power_of_two(block))
            return false;
        const std::uint32_t unit = block >= geometry.cluster ? geometry.cluster : kSector;
        // A damaged index can point back at itself: never read more blocks than it has.
        std::uint64_t blocks_left = allocation.found ? allocation.size / block + 1 : 0;
        std::size_t names = 0;

        // One index node, in order: the entries below a key before the key itself.
        const auto node = [&](auto &self, const std::uint8_t *p, const std::uint8_t *end,
                              int depth) -> bool
        {
            if (depth > kMaxNtfsDepth)
                return false;
            while (p + 16 <= end)
            {
                const std::uint16_t length = u16(p + 8);
                const std::uint16_t key = u16(p + 10);
                const std::uint16_t flags = u16(p + 12);
                if (length < 16 || p + length > end)
                    return false;
                if ((flags & 1) != 0) // a node below: its VCN is the entry's last 8 bytes
                {
                    if (!allocation.found || allocation.resident || length < 24 || blocks_left == 0)
                        return false;
                    --blocks_left;
                    const std::uint64_t vcn = u64(p + length - 8);
                    if (vcn > allocation.size / unit)
                        return false;
                    std::vector<std::uint8_t> below(block);
                    if (!read_runs(allocation.runs, vcn * unit, below.data(), block, nullptr) ||
                        std::memcmp(below.data(), "INDX", 4) != 0 || !fix_up(below.data(), block))
                        return false;
                    const std::uint8_t *header = below.data() + 0x18;
                    const std::uint32_t first = u32(header);
                    const std::uint32_t used = u32(header + 4);
                    if (0x18u + used > block || first >= used ||
                        !self(self, header + first, header + used, depth + 1))
                        return false;
                }
                if ((flags & 2) != 0) // the last entry has no key
                    break;
                if (16u + key <= length && key >= 0x42)
                {
                    if (++names > kMaxNtfsEntries)
                        return false;
                    emit(p + 16, key, u64(p) & kReferenceMask);
                }
                p += length;
            }
            return true;
        };
        const std::uint8_t *header = root.value.data() + 0x10;
        const std::uint32_t first = u32(header);
        const std::uint32_t used = u32(header + 4);
        if (0x10u + used > root.value.size() || first >= used)
            return false;
        return node(node, header + first, header + used, 0);
    }

    // A file name key's name, or false when it is one to leave out: a DOS-only name, ".", or
    // a "$" file of the root.
    static bool key_name(const std::uint8_t *key, std::uint16_t length, bool root,
                         std::u16string *out)
    {
        const std::size_t units = key[0x40];
        const std::uint8_t space = key[0x41];
        if (space == 2 || units == 0 || 0x42u + 2 * units > length)
            return false;
        out->resize(units);
        for (std::size_t i = 0; i < units; ++i)
            (*out)[i] = static_cast<char16_t>(u16(key + 0x42 + 2 * i));
        if (*out == u".")
            return false;
        return !(root && (*out)[0] == u'$');
    }

    // A file's size from its data and its time from its standard information.
    bool details(NtfsEntry *entry)
    {
        Attribute info;
        if (!load(entry->record, kStandardInformation, u"", &info) || !info.found ||
            !info.resident || info.value.size() < 0x10)
            return false;
        entry->mtime = unix_time(u64(info.value.data() + 0x08));
        if (entry->folder)
            return true;
        Attribute data;
        if (!load(entry->record, kData, u"", &data))
        {
            // Still listed, so the scan can say why it was left out.
            entry->refusal =
                data.too_many_runs ? NtfsRefusal::too_fragmented : NtfsRefusal::damaged;
            return data.too_many_runs;
        }
        entry->size = data.found ? data.size : 0;
        if (!data.found)
            entry->refusal = NtfsRefusal::damaged;
        else if ((data.flags & kEncryptedFlag) != 0)
            entry->refusal = NtfsRefusal::encrypted;
        else if ((data.flags & kCompressedFlag) != 0)
            entry->refusal = NtfsRefusal::compressed;
        return true;
    }
};

NtfsVolume::NtfsVolume() = default;
NtfsVolume::~NtfsVolume() = default;

bool NtfsVolume::mount(BlockDevice *disk, std::uint64_t offset)
{
    impl_ = std::make_unique<Impl>(disk, offset);
    Impl &v = *impl_;
    if (!read_boot(*disk, offset, &v.geometry))
    {
        impl_.reset();
        return false;
    }
    // The MFT's own map: its first record lies at the MFT's start, and its $DATA maps the rest.
    const std::uint32_t size = v.geometry.record_size;
    std::vector<std::uint8_t> first(size);
    bool has_list = false;
    Attribute map;
    bool ok = v.read(v.geometry.mft_cluster * v.geometry.cluster, first.data(), size) &&
              std::memcmp(first.data(), "FILE", 4) == 0 && fix_up(first.data(), size);
    for (const std::uint8_t *a = ok ? next_attribute(first.data(), size, nullptr) : nullptr;
         a != nullptr; a = next_attribute(first.data(), size, a))
    {
        if (u32(a) == kAttributeList)
            has_list = true;
        if (u32(a) == kData && attribute_named(a, u"") && a[8] != 0 &&
            !v.decode_runs(a, u32(a + 4), &map))
            ok = false;
    }
    ok = ok && !map.runs.empty();
    if (ok)
    {
        v.mft = std::move(map.runs);
        if (has_list) // a fragmented MFT: the rest of its map is in extension records
        {
            Attribute whole;
            if (v.load(0, kData, u"", &whole) && whole.found && !whole.runs.empty())
                v.mft = std::move(whole.runs);
        }
    }
    // The root must list, or this is no volume that can be read.
    std::vector<NtfsEntry> root;
    if (!ok || !list(kRootRecord, &root, false))
    {
        impl_.reset();
        return false;
    }
    Attribute name;
    if (v.load(kVolumeRecord, kVolumeName, u"", &name) && name.found && name.resident)
    {
        std::u16string units(name.value.size() / 2, u'\0');
        for (std::size_t i = 0; i < units.size(); ++i)
            units[i] = static_cast<char16_t>(u16(name.value.data() + 2 * i));
        v.label = utf8_of(units);
    }
    return true;
}

const std::string &NtfsVolume::label() const
{
    static const std::string none;
    return impl_ ? impl_->label : none;
}

bool NtfsVolume::list(std::uint64_t folder, std::vector<NtfsEntry> *out, bool details)
{
    out->clear();
    if (!impl_)
        return false;
    Impl &v = *impl_;
    const bool root = folder == kRootRecord;
    std::u16string name;
    const bool ok =
        v.walk_folder(folder,
                      [&](const std::uint8_t *key, std::uint16_t length, std::uint64_t record)
                      {
                          if (!Impl::key_name(key, length, root, &name))
                              return;
                          NtfsEntry entry;
                          entry.name = utf8_of(name);
                          entry.folder = (u32(key + 0x38) & kDirectoryFlag) != 0;
                          entry.size = entry.folder ? 0 : u64(key + 0x30);
                          entry.mtime = unix_time(u64(key + 0x10));
                          entry.record = record;
                          out->push_back(std::move(entry));
                      });
    if (!ok)
    {
        out->clear();
        return false;
    }
    if (details)
    {
        // A file whose record cannot be read is left out; the rest of the folder still lists.
        // C++17 spelling of Mediathek's std::erase_if (VLC-PS5 builds as C++17).
        out->erase(std::remove_if(out->begin(), out->end(),
                                  [&](NtfsEntry &entry) { return !v.details(&entry); }),
                   out->end());
    }
    return true;
}

bool NtfsVolume::find(std::string_view path, NtfsEntry *out, std::string *spelled)
{
    if (!impl_)
        return false;
    Impl &v = *impl_;
    NtfsEntry here;
    here.folder = true;
    here.record = kRootRecord;
    int depth = 0;
    std::u16string want;
    std::u16string name;
    std::string as_on_disk;
    while (!path.empty())
    {
        while (!path.empty() && path.front() == '/')
            path.remove_prefix(1);
        if (path.empty())
            break;
        const std::size_t slash = std::min(path.find('/'), path.size());
        const std::string_view part = path.substr(0, slash);
        path.remove_prefix(slash);
        if (!here.folder || ++depth > kMaxNtfsDepth || !utf16_of(part, &want))
            return false;
        // The exact name wins; else the first that NTFS would take for it, ignoring case.
        bool exact = false;
        bool folded = false;
        NtfsEntry match;
        const bool root = here.record == kRootRecord;
        const bool ok =
            v.walk_folder(here.record,
                          [&](const std::uint8_t *key, std::uint16_t length, std::uint64_t record)
                          {
                              if (exact || !Impl::key_name(key, length, root, &name) ||
                                  name.size() != want.size())
                                  return;
                              const bool same = name == want;
                              bool alike = true;
                              for (std::size_t i = 0; !same && alike && i < name.size(); ++i)
                                  alike = v.fold(name[i]) == v.fold(want[i]);
                              if (!alike || (folded && !same))
                                  return;
                              exact = same;
                              folded = true;
                              match.name = utf8_of(name);
                              match.folder = (u32(key + 0x38) & kDirectoryFlag) != 0;
                              match.size = match.folder ? 0 : u64(key + 0x30);
                              match.mtime = unix_time(u64(key + 0x10));
                              match.record = record;
                          });
        if (!ok || !folded)
            return false;
        here = std::move(match);
        as_on_disk += "/";
        as_on_disk += here.name;
    }
    if (here.record != kRootRecord && !v.details(&here))
        return false;
    *out = std::move(here);
    if (spelled != nullptr)
        *spelled = as_on_disk.empty() ? std::string("/") : as_on_disk;
    return true;
}

NtfsRefusal NtfsVolume::refusal(std::uint64_t record)
{
    if (!impl_)
        return NtfsRefusal::damaged;
    Attribute data;
    if (!impl_->load(record, kData, u"", &data))
        return data.too_many_runs ? NtfsRefusal::too_fragmented : NtfsRefusal::damaged;
    if (!data.found)
        return NtfsRefusal::damaged;
    if ((data.flags & kEncryptedFlag) != 0)
        return NtfsRefusal::encrypted;
    if ((data.flags & kCompressedFlag) != 0)
        return NtfsRefusal::compressed;
    return NtfsRefusal::none;
}

std::vector<NtfsSpot> find_ntfs_volumes(BlockDevice &disk)
{
    std::vector<NtfsSpot> spots;
    Geometry geometry;
    if (read_boot(disk, 0, &geometry))
    {
        spots.push_back(NtfsSpot{"", 0});
        return spots;
    }
    std::uint8_t first[kBlockAlign];
    if (disk.read(0, first, kBlockAlign) < static_cast<int>(kSector) || first[510] != 0x55 ||
        first[511] != 0xAA)
        return spots;
    const auto add = [&](std::size_t index, std::uint64_t lba)
    {
        // A drive with 4 KiB sectors counts its LBAs in those.
        for (const std::uint64_t sector : {std::uint64_t{kSector}, std::uint64_t{kBlockAlign}})
            if (lba <= std::numeric_limits<std::uint64_t>::max() / sector &&
                read_boot(disk, lba * sector, &geometry))
            {
                spots.push_back(NtfsSpot{"p" + std::to_string(index + 1), lba * sector});
                return;
            }
    };
    bool gpt = false;
    for (std::size_t i = 0; i < 4; ++i)
    {
        const std::uint8_t *entry = first + 0x1BE + 16 * i;
        const std::uint8_t type = entry[4];
        if (type == 0xEE)
            gpt = true;
        // Empty, extended and GPT entries hold no volume of their own.
        if (type == 0 || type == 0x05 || type == 0x0F || type == 0x85 || type == 0xEE)
            continue;
        add(i, u32(entry + 8));
    }
    if (!gpt)
        return spots;
    std::uint8_t header[kBlockAlign];
    for (const std::uint32_t sector : {kSector, kBlockAlign})
    {
        const std::uint64_t start = sector & ~static_cast<std::uint64_t>(kBlockAlign - 1);
        if (disk.read(start, header, kBlockAlign) < static_cast<int>(kSector))
            continue;
        const std::uint8_t *h = header + (sector - start);
        if (std::memcmp(h, "EFI PART", 8) != 0)
            continue;
        const std::uint64_t table = u64(h + 0x48);
        const std::uint32_t count = std::min<std::uint32_t>(u32(h + 0x50), 128);
        const std::uint32_t size = u32(h + 0x54);
        if (size < 128 || size > 1024 || table > std::numeric_limits<std::uint64_t>::max() / sector)
            break;
        Reader reader(&disk);
        std::vector<std::uint8_t> entries(static_cast<std::size_t>(count) * size);
        if (!reader.read(table * sector, entries.data(), entries.size()))
            break;
        for (std::uint32_t i = 0; i < count; ++i)
        {
            const std::uint8_t *entry = entries.data() + static_cast<std::size_t>(i) * size;
            if (std::all_of(entry, entry + 16, [](std::uint8_t b) { return b == 0; }))
                continue;
            const std::uint64_t lba = u64(entry + 32);
            if (lba <= std::numeric_limits<std::uint64_t>::max() / sector &&
                read_boot(disk, lba * sector, &geometry))
                spots.push_back(NtfsSpot{"p" + std::to_string(i + 1), lba * sector});
        }
        break;
    }
    return spots;
}

struct NtfsFile::Impl
{
    NtfsVolume::Impl *volume = nullptr;
    Attribute data;
    std::size_t hint = 0;
};

NtfsFile::NtfsFile() = default;
NtfsFile::~NtfsFile() = default;

bool NtfsFile::open(NtfsVolume *volume, std::uint64_t record)
{
    impl_.reset();
    if (volume == nullptr || !volume->impl_)
        return false;
    auto file = std::make_unique<Impl>();
    file->volume = volume->impl_.get();
    if (!file->volume->load(record, kData, u"", &file->data) || !file->data.found ||
        (file->data.flags & (kCompressedFlag | kEncryptedFlag)) != 0)
        return false;
    impl_ = std::move(file);
    return true;
}

std::uint64_t NtfsFile::size() const
{
    return impl_ ? impl_->data.size : 0;
}

int NtfsFile::read(std::uint64_t at, std::uint8_t *buffer, std::uint32_t size)
{
    if (!impl_)
        return -EBADF;
    const Attribute &data = impl_->data;
    if (at >= data.size || size == 0)
        return 0;
    const auto take = static_cast<std::size_t>(
        std::min<std::uint64_t>({size, data.size - at, std::uint64_t{1} << 30}));
    if (data.resident)
    {
        if (at + take > data.value.size())
            return -EIO;
        std::memcpy(buffer, data.value.data() + at, take);
        return static_cast<int>(take);
    }
    // Past the written part a file reads as zeros.
    const std::size_t real =
        at >= data.initialized
            ? 0
            : static_cast<std::size_t>(std::min<std::uint64_t>(take, data.initialized - at));
    if (real > 0 && !impl_->volume->read_runs(data.runs, at, buffer, real, &impl_->hint))
        return -EIO;
    std::memset(buffer + real, 0, take - real);
    return static_cast<int>(take);
}



} // namespace ntfs_impl

namespace ntfs_impl
{
namespace app
{

constexpr int kDiskHelperPort = 9791; // PORT in helper/vlc-ntfs-disk.c
constexpr int kLoaderPort = 9021;
// A disk that stops answering ends the listing instead of freezing the UI.
constexpr int kTimeoutSeconds = 10;
// After the payload is sent, how long the helper may take to start listening.
constexpr int kStartTries = 30;
constexpr int kStartTriesWatch = 10;
constexpr int kStartPauseMicroseconds = 100000;
// Retry throttle after a failed helper connect/spawn (watch is called every 2 s).
constexpr std::int64_t kThrottleUs = 30LL * 1000000LL;
// Folders with this name (and files starting with '$' or ending in ".part") are skipped.
constexpr const char *kSystemFolder = "System Volume Information";
// Root is depth 0; subfolders are recursed while depth < kMaxScanDepth.
constexpr int kMaxScanDepth = 4;

std::int64_t monotonic_us()
{
    struct timespec ts {};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return static_cast<std::int64_t>(ts.tv_sec) * 1000000LL +
           static_cast<std::int64_t>(ts.tv_nsec) / 1000;
}

bool write_all(int fd, const void *data, std::size_t size)
{
    const auto *p = static_cast<const std::uint8_t *>(data);
    while (size > 0) {
        const ssize_t written = ::write(fd, p, size);
        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0)
            return false;
        p += written;
        size -= static_cast<std::size_t>(written);
    }
    return true;
}

bool read_all(int fd, void *data, std::size_t size)
{
    auto *p = static_cast<std::uint8_t *>(data);
    while (size > 0) {
        const ssize_t got = ::read(fd, p, size);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0)
            return false;
        p += got;
        size -= static_cast<std::size_t>(got);
    }
    return true;
}

bool read_line(int fd, std::string *out)
{
    out->clear();
    char c = 0;
    while (out->size() < 512) {
        if (!read_all(fd, &c, 1))
            return false;
        if (c == '\n')
            return true;
        out->push_back(c);
    }
    return false;
}

bool read_file(const char *path, std::string *out, std::size_t max_size)
{
    FILE *f = std::fopen(path, "rb");
    if (!f)
        return false;
    out->clear();
    char buf[65536];
    std::size_t total = 0;
    while (total < max_size) {
        std::size_t want = sizeof buf;
        if (want > max_size - total)
            want = max_size - total;
        const std::size_t got = std::fread(buf, 1, want, f);
        if (got == 0)
            break;
        out->append(buf, got);
        total += got;
    }
    const bool ok = std::ferror(f) == 0;
    std::fclose(f);
    return ok;
}

const char *image_path()
{
    const char *p = std::getenv("VLCPS5_NTFS_IMAGE");
    return (p && *p) ? p : nullptr;
}

std::string helper_elf_path()
{
    const char *base = plat_data_dir();
    if (!base || !*base)
        return std::string();
    return std::string(base) + "/assets/helper/vlc-ntfs-disk.elf";
}

enum class PayloadSent
{
    ok,
    no_socket,
    no_loader,
    closed,
};

PayloadSent send_payload(const std::string &elf)
{
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return PayloadSent::no_socket;
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_port = htons(kLoaderPort);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) < 0) {
        std::fprintf(stderr, "ntfs: connect loader %d errno=%d\n", kLoaderPort, errno);
        ::close(fd);
        return PayloadSent::no_loader;
    }
    std::size_t sent = 0;
    while (sent < elf.size()) {
        const ssize_t written = ::write(fd, elf.data() + sent, elf.size() - sent);
        if (written <= 0)
            break;
        sent += static_cast<std::size_t>(written);
    }
    ::close(fd);
    return sent == elf.size() ? PayloadSent::ok : PayloadSent::closed;
}

int try_connect()
{
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_port = htons(kDiskHelperPort);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) < 0) {
        static int last_errno = 0;
        if (errno != last_errno) {
            last_errno = errno;
            std::fprintf(stderr, "ntfs: connect %d errno=%d\n", kDiskHelperPort, errno);
        }
        ::close(fd);
        return -1;
    }
    timeval timeout {};
    timeout.tv_sec = kTimeoutSeconds;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);
    return fd;
}

// A connection to the reader, starting the payload first when it is not running.
int connect_helper(int start_tries)
{
    int fd = try_connect();
    if (fd >= 0) {
        static bool logged = false;
        if (!logged) {
            logged = true;
            std::fprintf(stderr, "ntfs: connected to helper on port %d\n", kDiskHelperPort);
        }
        return fd;
    }

    // Serialize spawning so concurrent callers do not send the payload twice.
    static std::mutex spawn_mutex;
    std::lock_guard<std::mutex> lock(spawn_mutex);
    fd = try_connect();
    if (fd >= 0)
        return fd;

    const std::string elf_path = helper_elf_path();
    std::string elf;
    if (elf_path.empty() || !read_file(elf_path.c_str(), &elf, 8u << 20) || elf.empty()) {
        std::fprintf(stderr, "ntfs: helper missing: %s\n", elf_path.c_str());
        return -1;
    }
    const PayloadSent sent = send_payload(elf);
    if (sent != PayloadSent::ok) {
        std::fprintf(stderr, "ntfs: helper not started: %s\n",
                     sent == PayloadSent::no_loader ? "no loader" : "loader failed");
        return -1;
    }
    for (int i = 0; i < start_tries && fd < 0; ++i) {
        usleep(kStartPauseMicroseconds);
        fd = try_connect();
    }
    std::fprintf(stderr, "ntfs: helper started %s (port %d)\n",
                 fd >= 0 ? "ok" : "but not answering", kDiskHelperPort);
    return fd;
}

// A disk backed by the helper socket, or by VLCPS5_NTFS_IMAGE on the host test build.
class HelperDisk : public BlockDevice
{
  public:
    HelperDisk() = default;
    ~HelperDisk() override { close_all(); }
    HelperDisk(const HelperDisk &) = delete;
    HelperDisk &operator=(const HelperDisk &) = delete;

    int open(const std::string &disk);
    int read(std::uint64_t offset, std::uint8_t *buffer, std::uint32_t size) override;

  private:
    void close_all()
    {
        if (socket_ >= 0) {
            ::close(socket_);
            socket_ = -1;
        }
        if (image_fd_ >= 0) {
            ::close(image_fd_);
            image_fd_ = -1;
        }
    }

    int socket_ = -1;
    int image_fd_ = -1;
};

int HelperDisk::open(const std::string &disk)
{
    close_all();
    if (const char *img = image_path()) {
        // Host test: the image file stands in for da0 only.
        if (disk != "da0")
            return -ENOENT;
        image_fd_ = ::open(img, O_RDONLY);
        return image_fd_ >= 0 ? 0 : -errno;
    }
    socket_ = connect_helper(kStartTries);
    if (socket_ < 0)
        return -ECONNREFUSED;
    const std::string request = "OPEN " + disk + "\n";
    std::string reply;
    if (!write_all(socket_, request.data(), request.size()) ||
        !read_line(socket_, &reply) || reply != "OK") {
        std::fprintf(stderr, "ntfs: %s: helper could not open it (%s)\n",
                     disk.c_str(), reply.c_str());
        ::close(socket_);
        socket_ = -1;
        int code = 0;
        if (reply.compare(0, 4, "ERR ") == 0)
            code = std::atoi(reply.c_str() + 4);
        return code > 0 ? -code : -EIO;
    }
    return 0;
}

int HelperDisk::read(std::uint64_t offset, std::uint8_t *buffer, std::uint32_t size)
{
    if (image_fd_ >= 0) {
        std::size_t done = 0;
        while (done < size) {
            const ssize_t got = ::pread(image_fd_, buffer + done, size - done,
                                        static_cast<off_t>(offset + done));
            if (got < 0) {
                if (errno == EINTR)
                    continue;
                return -errno;
            }
            if (got == 0)
                break;
            done += static_cast<std::size_t>(got);
        }
        return static_cast<int>(done);
    }
    if (socket_ < 0)
        return -EBADF;
    std::uint8_t request[12];
    for (int i = 0; i < 8; ++i)
        request[i] = static_cast<std::uint8_t>(offset >> (8 * i));
    for (int i = 0; i < 4; ++i)
        request[8 + i] = static_cast<std::uint8_t>(size >> (8 * i));
    std::uint8_t header[4];
    if (!write_all(socket_, request, sizeof request) ||
        !read_all(socket_, header, sizeof header))
        return -EIO;
    const auto got = static_cast<std::int32_t>(
        static_cast<std::uint32_t>(header[0]) |
        static_cast<std::uint32_t>(header[1]) << 8 |
        static_cast<std::uint32_t>(header[2]) << 16 |
        static_cast<std::uint32_t>(header[3]) << 24);
    if (got < 0)
        return got;
    if (static_cast<std::uint32_t>(got) > size ||
        !read_all(socket_, buffer, static_cast<std::size_t>(got)))
        return -EIO;
    return got;
}

// The disks the helper reports (or da0 for a host image). `ok` is false when the helper could
// not be reached or answered badly, which drives the retry throttle.
std::vector<std::string> list_disks(int start_tries, bool *ok)
{
    std::vector<std::string> disks;
    if (ok)
        *ok = false;
    if (const char *img = image_path()) {
        if (::access(img, R_OK) == 0) {
            disks.push_back("da0");
            if (ok)
                *ok = true;
        }
        return disks;
    }
    const int fd = connect_helper(start_tries);
    if (fd < 0)
        return disks;
    std::string line;
    const bool good = write_all(fd, "LIST\n", 5) && read_line(fd, &line);
    if (good) {
        std::size_t at = 0;
        while (at < line.size()) {
            std::size_t end = line.find(' ', at);
            if (end == std::string::npos)
                end = line.size();
            if (end > at)
                disks.push_back(line.substr(at, end - at));
            at = end + 1;
        }
    }
    ::close(fd);
    if (ok)
        *ok = good;
    return disks;
}

// ---- ntfs:// path handling ----

struct NtfsPath
{
    std::string disk;        // "da0"
    std::string suffix;      // "" or "p1"
    std::string volume_path; // "/Movies/Film.mkv"
    bool valid = false;
};

NtfsPath parse_ntfs_path(const std::string &path)
{
    NtfsPath out;
    if (!ntfs_is_path(path))
        return out;
    const std::string rest = path.substr(7);
    const std::size_t slash = rest.find('/');
    if (slash == std::string::npos)
        return out;
    const std::string host = rest.substr(0, slash);
    out.volume_path = rest.substr(slash);
    if (out.volume_path.size() < 2)
        return out; // "/" is the volume root, not a file
    if (host.size() < 3 || host[0] != 'd' || host[1] != 'a')
        return out;
    std::size_t i = 2;
    const std::size_t digits_start = i;
    while (i < host.size() && host[i] >= '0' && host[i] <= '9')
        ++i;
    if (i == digits_start)
        return out;
    out.disk = host.substr(0, i);
    if (i < host.size()) {
        if (host[i] != 'p')
            return out;
        const std::size_t p_start = i + 1;
        std::size_t j = p_start;
        while (j < host.size() && host[j] >= '0' && host[j] <= '9')
            ++j;
        if (j == p_start || j != host.size())
            return out;
        out.suffix = host.substr(i); // "p1"
    }
    out.valid = true;
    return out;
}

// One open file: its own helper connection, mounted volume and NTFS file. Used by one thread.
struct NtfsStream
{
    HelperDisk disk;
    NtfsVolume volume;
    NtfsFile file;
    std::uint64_t size = 0;
    std::uint64_t pos = 0;
};

NtfsStream *open_stream(const std::string &path)
{
    const NtfsPath np = parse_ntfs_path(path);
    if (!np.valid)
        return nullptr;
    auto *s = new (std::nothrow) NtfsStream();
    if (!s)
        return nullptr;
    if (s->disk.open(np.disk) != 0) {
        delete s;
        return nullptr;
    }
    const std::vector<NtfsSpot> spots = ntfs_impl::find_ntfs_volumes(s->disk);
    std::uint64_t offset = 0;
    bool found = false;
    for (const NtfsSpot &spot : spots) {
        if (spot.suffix == np.suffix) {
            offset = spot.offset;
            found = true;
            break;
        }
    }
    if (!found || !s->volume.mount(&s->disk, offset)) {
        delete s;
        return nullptr;
    }
    NtfsEntry entry;
    if (!s->volume.find(np.volume_path, &entry, nullptr) || entry.folder ||
        entry.refusal != NtfsRefusal::none) {
        delete s;
        return nullptr;
    }
    if (!s->file.open(&s->volume, entry.record)) {
        delete s;
        return nullptr;
    }
    s->size = s->file.size();
    s->pos = 0;
    return s;
}

// ---- libvlc media callbacks ----

struct OpenCtx
{
    std::string path;
};

int media_open_cb(void *opaque, void **datap, std::uint64_t *sizep)
{
    auto *ctx = static_cast<OpenCtx *>(opaque);
    if (!ctx || !datap || !sizep)
        return -1;
    NtfsStream *s = open_stream(ctx->path);
    if (!s)
        return -1;
    *datap = s;
    *sizep = s->size;
    return 0;
}

ssize_t media_read_cb(void *opaque, unsigned char *buf, std::size_t len)
{
    auto *s = static_cast<NtfsStream *>(opaque);
    if (!s || !buf)
        return -1;
    if (s->pos >= s->size)
        return 0;
    const std::uint64_t remaining = s->size - s->pos;
    std::size_t want = len;
    if (want > remaining)
        want = static_cast<std::size_t>(remaining);
    if (want > kMaxBlockRead)
        want = kMaxBlockRead;
    if (want == 0)
        return 0;
    const int got = s->file.read(s->pos, reinterpret_cast<std::uint8_t *>(buf),
                                 static_cast<std::uint32_t>(want));
    if (got < 0)
        return -1;
    if (got == 0)
        return 0;
    s->pos += static_cast<std::uint64_t>(got);
    return static_cast<ssize_t>(got);
}

int media_seek_cb(void *opaque, std::uint64_t offset)
{
    auto *s = static_cast<NtfsStream *>(opaque);
    if (!s)
        return -1;
    if (offset > s->size)
        return -1;
    s->pos = offset;
    return 0;
}

void media_close_cb(void *opaque)
{
    delete static_cast<NtfsStream *>(opaque);
}

// ---- Directory scan ----

bool ascii_ieq(const std::string &a, const char *b)
{
    const std::size_t n = std::strlen(b);
    if (a.size() != n)
        return false;
    for (std::size_t i = 0; i < n; ++i) {
        unsigned char ca = static_cast<unsigned char>(a[i]);
        unsigned char cb = static_cast<unsigned char>(b[i]);
        if (ca >= 'A' && ca <= 'Z')
            ca = static_cast<unsigned char>(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z')
            cb = static_cast<unsigned char>(cb - 'A' + 'a');
        if (ca != cb)
            return false;
    }
    return true;
}

bool is_part_file(const std::string &name)
{
    const char *ext = ".part";
    const std::size_t n = 5;
    if (name.size() <= n)
        return false;
    for (std::size_t i = 0; i < n; ++i) {
        unsigned char c = static_cast<unsigned char>(name[name.size() - n + i]);
        if (c >= 'A' && c <= 'Z')
            c = static_cast<unsigned char>(c - 'A' + 'a');
        if (c != static_cast<unsigned char>(ext[i]))
            return false;
    }
    return true;
}

void scan_folder(NtfsVolume &vol, std::uint64_t folder, const std::string &url,
                 const std::string &rel, int depth, std::vector<NtfsItem> *files)
{
    std::vector<NtfsEntry> entries;
    if (!vol.list(folder, &entries, true))
        return;
    for (const NtfsEntry &e : entries) {
        if (e.name.empty() || e.name[0] == '$')
            continue;
        if (is_part_file(e.name))
            continue;
        if (e.folder) {
            if (ascii_ieq(e.name, kSystemFolder))
                continue;
            if (depth < kMaxScanDepth)
                scan_folder(vol, e.record, url, rel + "/" + e.name, depth + 1, files);
} else {
            if (e.refusal != NtfsRefusal::none)
                continue;
            if (files->size() >= kMaxNtfsEntries)
                return;
            NtfsItem item;
            item.path = url + rel + "/" + e.name;
            item.name = e.name;
            item.folder = rel.empty() ? url : url + rel;
            item.size = static_cast<std::int64_t>(e.size);
            item.mtime = e.mtime;
            files->push_back(item);
        }
    }
}

// ---- Failure throttle ----

// When the helper cannot be started (payload missing, loader absent) every scan or watch tick
// would otherwise pay the full spawn timeout again. One failure silences both entry points for
// kThrottleUs; any successful contact clears it.
struct Throttle
{
    std::mutex mutex;
    std::int64_t last_failure = 0;
};

Throttle &throttle_state()
{
    static Throttle state;
    return state;
}

bool throttled()
{
    Throttle &state = throttle_state();
    std::lock_guard<std::mutex> lock(state.mutex);
    if (state.last_failure == 0)
        return false;
    const std::int64_t now = monotonic_us();
    if (now <= 0 || now < state.last_failure)
        return false; // clock unavailable: never wedge scanning
    return now - state.last_failure < kThrottleUs;
}

void note_failure()
{
    Throttle &state = throttle_state();
    std::lock_guard<std::mutex> lock(state.mutex);
    const std::int64_t now = monotonic_us();
    state.last_failure = now > 0 ? now : 1;
}

void clear_failure()
{
    Throttle &state = throttle_state();
    std::lock_guard<std::mutex> lock(state.mutex);
    state.last_failure = 0;
}

// ---- Volume and file enumeration ----

void clear_browse_cache(); // defined with the Browse caches below

// One helper connection per disk, one mounted volume per partition; nothing is shared between
// disks or between this scan and playback. Browse listings cache separately.
int scan_disks(std::vector<std::string> *roots, std::vector<NtfsItem> *files)
{
    clear_browse_cache();
    bool ok = false;
    const std::vector<std::string> disks = list_disks(kStartTries, &ok);
    if (!ok) {
        note_failure();
        return 0;
    }
    clear_failure();
    int volumes = 0;
    for (const std::string &disk : disks) {
        HelperDisk hd;
        if (hd.open(disk) != 0)
            continue;
        const std::vector<NtfsSpot> spots = find_ntfs_volumes(hd);
        for (const NtfsSpot &spot : spots) {
            NtfsVolume vol;
            if (!vol.mount(&hd, spot.offset))
                continue;
            const std::string url = "ntfs://" + disk + spot.suffix;
            if (roots)
                roots->push_back(url);
            ++volumes;
            if (files)
                scan_folder(vol, NtfsVolume::kRootRecord, url, std::string(), 0, files);
        }
    }
    return volumes;
}

std::string watch_signature()
{
    bool ok = false;
    const std::vector<std::string> disks = list_disks(kStartTriesWatch, &ok);
    if (!ok) {
        note_failure();
        return std::string();
    }
    clear_failure();
    std::string signature;
    for (const std::string &disk : disks) {
        if (!signature.empty())
            signature.push_back(' ');
        signature += disk;
    }
    return signature;
}

// ---- Media open context ----

// libvlc gives no destructor hook for the opaque pointer of libvlc_media_new_callbacks, so the
// context is interned per path: replaying a file reuses one small context, and the set stays
// bounded by the number of distinct files ever opened. Each open still builds its own stream.
OpenCtx *intern_ctx(const std::string &path)
{
    static std::mutex mutex;
    static std::vector<OpenCtx *> contexts;
    std::lock_guard<std::mutex> lock(mutex);
    for (OpenCtx *c : contexts) {
        if (c->path == path)
            return c;
    }
    OpenCtx *c = new (std::nothrow) OpenCtx();
    if (!c)
        return nullptr;
    c->path = path;
    contexts.push_back(c);
    return c;
}

// ---- Browse caches ----
//
// Entering or leaving a folder used to pay the whole price every time: a
// fresh helper connection, partition probe, volume mount (boot sector, MFT
// map, root listing) and a details() record read per entry, each step a
// socket round trip to the helper and a seek on the disk: about a second of
// frozen UI per folder change on the console. Now the mounted volume (and
// its helper connection) is kept per disk partition, folder listings are
// cached by path, and listings take name/type/size/time from the directory
// index alone (details=false; an encrypted/compressed file now lists but
// still refuses to open, as before). Playback streams keep their own
// connection and mount, untouched. The caches clear on ntfs_roots()
// (startup / Reload drives); a failed listing evicts its volume and retries
// once fresh, so an unplugged or swapped disk recovers on the next entry.
// Holding the connection also keeps the helper alive past its idle exit.
struct CachedVolume
{
    HelperDisk disk;      // declared first: the volume points into it
    NtfsVolume volume;
};

struct DirListing
{
    std::vector<std::string> subdirs;
    std::vector<NtfsItem> files;
};

struct BrowseCache
{
    std::mutex mutex;
    std::map<std::string, std::shared_ptr<CachedVolume>> volumes; // "da0p1" -> mount
    std::map<std::string, DirListing> dirs;                       // ntfs://... -> listing
    std::map<std::string, std::uint64_t> records;                 // folder path -> MFT record
};

BrowseCache &browse_cache()
{
    static BrowseCache cache;
    return cache;
}

void clear_browse_cache()
{
    BrowseCache &cache = browse_cache();
    std::lock_guard<std::mutex> lock(cache.mutex);
    cache.volumes.clear();
    cache.dirs.clear();
    cache.records.clear();
}

// Caller holds cache.mutex.
void evict_volume_locked(BrowseCache &cache, const std::string &key)
{
    cache.volumes.erase(key);
    const std::string prefix = "ntfs://" + key;
    for (auto it = cache.dirs.begin(); it != cache.dirs.end();)
        it = it->first.compare(0, prefix.size(), prefix) == 0 ? cache.dirs.erase(it) : std::next(it);
    for (auto it = cache.records.begin(); it != cache.records.end();)
        it = it->first.compare(0, prefix.size(), prefix) == 0 ? cache.records.erase(it)
                                                              : std::next(it);
}

// Caller holds cache.mutex. Null when the disk/partition cannot be mounted.
std::shared_ptr<CachedVolume> volume_locked(BrowseCache &cache, const std::string &disk,
                                            const std::string &suffix)
{
    const std::string key = disk + suffix;
    auto it = cache.volumes.find(key);
    if (it != cache.volumes.end())
        return it->second;
    auto cv = std::make_shared<CachedVolume>();
    if (cv->disk.open(disk) != 0)
        return nullptr;
    std::uint64_t offset = 0;
    bool found = false;
    for (const NtfsSpot &spot : find_ntfs_volumes(cv->disk)) {
        if (spot.suffix == suffix) {
            offset = spot.offset;
            found = true;
            break;
        }
    }
    if (!found || !cv->volume.mount(&cv->disk, offset))
        return nullptr;
    cache.volumes[key] = cv;
    return cv;
}

// One folder level only (Browse on demand; no recursive scan).
// Caller holds cache.mutex.
bool list_dir_locked(BrowseCache &cache, const std::string &dir, std::vector<std::string> *subdirs,
                     std::vector<NtfsItem> *files, bool *from_cache)
{
    *from_cache = false;
    auto hit = cache.dirs.find(dir);
    if (hit != cache.dirs.end()) {
        if (subdirs)
            *subdirs = hit->second.subdirs;
        if (files)
            *files = hit->second.files;
        *from_cache = true;
        return true;
    }
    // dir is ntfs://da0p1 or ntfs://da0p1/Movies/Sub (no trailing slash).
    NtfsPath np = parse_ntfs_path(dir + "/x");
    if (!np.valid)
        return false;
    std::string volume_dir = np.volume_path.substr(0, np.volume_path.size() - 2);
    if (volume_dir.empty())
        volume_dir = "/";
    std::shared_ptr<CachedVolume> cv = volume_locked(cache, np.disk, np.suffix);
    if (!cv)
        return false;
    std::uint64_t folder = NtfsVolume::kRootRecord;
    if (volume_dir != "/") {
        auto rec = cache.records.find(dir);
        if (rec != cache.records.end()) {
            folder = rec->second;
        } else {
            NtfsEntry entry;
            if (!cv->volume.find(volume_dir, &entry, nullptr) || !entry.folder)
                return false;
            folder = entry.record;
            cache.records[dir] = folder;
        }
    }
    std::vector<NtfsEntry> entries;
    if (!cv->volume.list(folder, &entries, false))
        return false;
    DirListing listing;
    for (const NtfsEntry &e : entries) {
        if (e.name.empty() || e.name[0] == '$' || is_part_file(e.name))
            continue;
        if (e.folder) {
            if (!ascii_ieq(e.name, kSystemFolder)) {
                listing.subdirs.push_back(e.name);
                cache.records[dir + "/" + e.name] = e.record;
            }
        } else {
            NtfsItem item;
            item.path = dir + "/" + e.name;
            item.name = e.name;
            item.folder = dir;
            item.size = static_cast<std::int64_t>(e.size);
            item.mtime = e.mtime;
            listing.files.push_back(item);
        }
    }
    if (subdirs)
        *subdirs = listing.subdirs;
    if (files)
        *files = listing.files;
    cache.dirs[dir] = std::move(listing);
    return true;
}

bool list_dir(const std::string &dir, std::vector<std::string> *subdirs,
              std::vector<NtfsItem> *files)
{
    const std::int64_t t0 = monotonic_us();
    BrowseCache &cache = browse_cache();
    bool from_cache = false;
    bool ok;
    {
        std::lock_guard<std::mutex> lock(cache.mutex);
        ok = list_dir_locked(cache, dir, subdirs, files, &from_cache);
        if (!ok) {
            // A dead cached connection (disk swapped, helper gone): drop it
            // and try once fresh before giving up.
            NtfsPath np = parse_ntfs_path(dir + "/x");
            if (np.valid) {
                evict_volume_locked(cache, np.disk + np.suffix);
                ok = list_dir_locked(cache, dir, subdirs, files, &from_cache);
            }
        }
    }
    const std::int64_t ms = t0 > 0 ? (monotonic_us() - t0) / 1000 : -1;
    std::fprintf(stderr, "ntfs: list_dir %s %lld ms%s%s\n", dir.c_str(),
                 static_cast<long long>(ms), from_cache ? " (cached)" : "",
                 ok ? "" : " (failed)");
    return ok;
}

// Whole small file (a subtitle), through the cached mount.
bool read_file(const std::string &path, std::string *out, std::size_t cap)
{
    const NtfsPath np = parse_ntfs_path(path);
    if (!np.valid || !out)
        return false;
    BrowseCache &cache = browse_cache();
    std::lock_guard<std::mutex> lock(cache.mutex);
    for (int attempt = 0; attempt < 2; ++attempt) {
        std::shared_ptr<CachedVolume> cv = volume_locked(cache, np.disk, np.suffix);
        NtfsEntry entry;
        NtfsFile file;
        if (cv && cv->volume.find(np.volume_path, &entry, nullptr) && !entry.folder &&
            entry.refusal == NtfsRefusal::none && entry.size <= cap &&
            file.open(&cv->volume, entry.record)) {
            out->clear();
            out->resize(static_cast<std::size_t>(entry.size));
            std::size_t done = 0;
            bool good = true;
            while (done < out->size()) {
                const std::uint32_t want = static_cast<std::uint32_t>(
                    std::min<std::size_t>(out->size() - done, kMaxBlockRead));
                const int got = file.read(done, reinterpret_cast<std::uint8_t *>(&(*out)[done]),
                                          want);
                if (got <= 0) {
                    good = false;
                    break;
                }
                done += static_cast<std::size_t>(got);
            }
            if (good)
                return true;
        }
        evict_volume_locked(cache, np.disk + np.suffix);
    }
    return false;
}

} // namespace app
} // namespace ntfs_impl

// ---- Public interface ----

bool ntfs_is_path(const std::string &path)
{
    return path.size() > 7 && path.compare(0, 7, "ntfs://") == 0;
}

int ntfs_scan(std::vector<std::string> *roots, std::vector<NtfsItem> *files)
{
    if (ntfs_impl::app::throttled())
        return 0;
    return ntfs_impl::app::scan_disks(roots, files);
}

int ntfs_roots(std::vector<std::string> *roots)
{
    if (ntfs_impl::app::throttled())
        return 0;
    return ntfs_impl::app::scan_disks(roots, nullptr);
}

bool ntfs_list_dir(const std::string &dir, std::vector<std::string> *subdirs,
                   std::vector<NtfsItem> *files)
{
    if (!ntfs_is_path(dir))
        return false;
    return ntfs_impl::app::list_dir(dir, subdirs, files);
}

bool ntfs_read_file(const std::string &path, std::string *out, std::size_t cap)
{
    if (!ntfs_is_path(path))
        return false;
    return ntfs_impl::app::read_file(path, out, cap);
}

std::string ntfs_watch_signature()
{
    if (ntfs_impl::app::throttled())
        return std::string();
    return ntfs_impl::app::watch_signature();
}

libvlc_media_t *ntfs_media_new(libvlc_instance_t *vlc, const std::string &path)
{
#if defined(NTFS_HAVE_VLC)
    if (!vlc || !ntfs_is_path(path))
        return nullptr;
    ntfs_impl::app::OpenCtx *ctx = ntfs_impl::app::intern_ctx(path);
    if (!ctx)
        return nullptr;
    return libvlc_media_new_callbacks(vlc, ntfs_impl::app::media_open_cb,
                                      ntfs_impl::app::media_read_cb,
                                      ntfs_impl::app::media_seek_cb,
                                      ntfs_impl::app::media_close_cb, ctx);
#else
    (void)vlc;
    (void)path;
    return nullptr;
#endif
}
