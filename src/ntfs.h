// VLC-PS5 - NTFS drives the console does not mount: public interface for the reader.
// Copyright (C) 2026 BlackBearReloaded
// SPDX-License-Identifier: GPL-3.0-or-later
//
// The app sandbox has no /dev/daN. A root helper payload exposes raw disks over 127.0.0.1:9791
// and the app parses NTFS itself. Everything here degrades to "no NTFS disks" when the helper
// or loader is unavailable, so the existing UI keeps working unchanged.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

struct libvlc_instance_t;
struct libvlc_media_t;

// True for a path of the form ntfs://da0p1/Movies/Film.mkv.
bool ntfs_is_path(const std::string &path);

struct NtfsItem
{
    std::string path;   // ntfs://da0p1/Movies/Film.mkv
    std::string name;   // Film.mkv
    std::string folder; // ntfs://da0p1/Movies
    int64_t size = 0;
    int64_t mtime = 0;
};

// Appends every readable NTFS volume root and every readable file below it (depth-capped).
// Returns the number of volumes found; appends nothing when no disk/helper is available.
int ntfs_scan(std::vector<std::string> *roots, std::vector<NtfsItem> *files);

// Volume roots only (ntfs://da0p1, ...), no file scan. Returns the count.
int ntfs_roots(std::vector<std::string> *roots);

// One folder level of an NTFS path (a root or ntfs://da0p1/Movies): subfolder
// names and files in that level only. False when it cannot be listed.
bool ntfs_list_dir(const std::string &dir, std::vector<std::string> *subdirs,
                   std::vector<NtfsItem> *files);

// Reads a whole (small) NTFS file into memory, at most cap bytes. For
// subtitle files, which libvlc cannot open by ntfs:// address. False on
// failure or when the file is larger than cap.
bool ntfs_read_file(const std::string &path, std::string *out, std::size_t cap);

// Cheap hot-plug signature: the disk list string, stable while the disks do not change.
std::string ntfs_watch_signature();

// Builds a libvlc media whose callbacks stream the NTFS file, or nullptr on failure.
libvlc_media_t *ntfs_media_new(libvlc_instance_t *vlc, const std::string &path);
