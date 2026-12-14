using System;
using System.Collections.Generic;
using System.IO;

namespace CTFAK.Utils
{
    // Reads the icon groups of a PE file without the Windows loader, in the
    // order EnumResourceNames gives them, as .ico files.
    public static class PeIcons
    {
        private const int RtIcon = 3;
        private const int RtGroupIcon = 14;

        public static List<byte[]> Read(byte[] pe)
        {
            var icons = new List<byte[]>();
            var image = new Image(pe);
            if (image.ResourceOffset < 0) return icons;
            var groups = image.Find(image.ResourceOffset, RtGroupIcon);
            if (groups < 0) return icons;
            foreach (var group in image.Entries(groups))
            {
                if (!group.IsDirectory) continue;
                var dir = image.FirstData(group.Offset);
                if (dir == null || dir.Length < 6) continue;
                icons.Add(BuildIco(image, dir));
            }
            return icons;
        }

        private static byte[] BuildIco(Image image, byte[] dir)
        {
            int count = BitConverter.ToUInt16(dir, 4);
            count = Math.Min(count, (dir.Length - 6) / 14);
            var pictures = new byte[count][];
            for (int i = 0; i < count; i++)
            {
                ushort id = BitConverter.ToUInt16(dir, 6 + 14 * i + 12);
                var icons = image.Find(image.ResourceOffset, RtIcon);
                var entry = icons < 0 ? -1 : image.Find(icons, id);
                pictures[i] = entry < 0 ? new byte[0] : image.FirstData(entry) ?? new byte[0];
            }
            using (var dst = new BinaryWriter(new MemoryStream()))
            {
                dst.Write(dir, 0, 4);
                dst.Write((ushort) count);
                int picOffset = 6 + 16 * count;
                for (int i = 0; i < count; i++)
                {
                    dst.Write(dir, 6 + 14 * i, 8);
                    dst.Write(pictures[i].Length);
                    dst.Write(picOffset);
                    picOffset += pictures[i].Length;
                }
                foreach (var picture in pictures) dst.Write(picture);
                return ((MemoryStream) dst.BaseStream).ToArray();
            }
        }

        private struct Entry
        {
            public uint Id;
            public bool IsDirectory;
            public int Offset;
        }

        private class Image
        {
            private readonly byte[] data;
            private readonly List<int[]> sections = new List<int[]>();
            public readonly int ResourceOffset = -1;

            public Image(byte[] pe)
            {
                data = pe;
                if (pe.Length < 0x40 || pe[0] != 'M' || pe[1] != 'Z') return;
                int nt = I32(0x3C);
                if (nt < 0 || nt + 24 > pe.Length || I32(nt) != 0x4550) return;
                int sectionCount = U16(nt + 6);
                int optionalSize = U16(nt + 20);
                int optional = nt + 24;
                int magic = U16(optional);
                int directories = optional + (magic == 0x20B ? 112 : 96);
                int table = optional + optionalSize;
                for (int i = 0; i < sectionCount; i++)
                {
                    int s = table + 40 * i;
                    if (s + 40 > pe.Length) break;
                    sections.Add(new[] {I32(s + 12), Math.Max(I32(s + 8), I32(s + 16)), I32(s + 20)});
                }
                if (directories + 24 > pe.Length) return;
                int resourceRva = I32(directories + 16);
                if (resourceRva != 0) ResourceOffset = ToOffset(resourceRva);
            }

            public IEnumerable<Entry> Entries(int dirOffset)
            {
                if (dirOffset < 0 || dirOffset + 16 > data.Length) yield break;
                int count = U16(dirOffset + 12) + U16(dirOffset + 14);
                for (int i = 0; i < count; i++)
                {
                    int e = dirOffset + 16 + 8 * i;
                    if (e + 8 > data.Length) yield break;
                    uint target = (uint) I32(e + 4);
                    yield return new Entry
                    {
                        Id = (uint) I32(e),
                        IsDirectory = (target & 0x80000000) != 0,
                        Offset = ResourceOffset + (int) (target & 0x7FFFFFFF)
                    };
                }
            }

            public int Find(int dirOffset, uint id)
            {
                foreach (var entry in Entries(dirOffset))
                    if (entry.Id == id && entry.IsDirectory) return entry.Offset;
                return -1;
            }

            // The data of the first language under a name directory.
            public byte[] FirstData(int nameDir)
            {
                foreach (var entry in Entries(nameDir))
                {
                    if (entry.IsDirectory || entry.Offset + 16 > data.Length) continue;
                    int offset = ToOffset(I32(entry.Offset));
                    int size = I32(entry.Offset + 4);
                    if (offset < 0 || size < 0 || offset + size > data.Length) return null;
                    var result = new byte[size];
                    Array.Copy(data, offset, result, 0, size);
                    return result;
                }
                return null;
            }

            private int ToOffset(int rva)
            {
                foreach (var s in sections)
                    if (rva >= s[0] && rva < s[0] + s[1]) return rva - s[0] + s[2];
                return -1;
            }

            private int I32(int at) => at >= 0 && at + 4 <= data.Length ? BitConverter.ToInt32(data, at) : -1;
            private int U16(int at) => at >= 0 && at + 2 <= data.Length ? BitConverter.ToUInt16(data, at) : 0;
        }
    }
}
