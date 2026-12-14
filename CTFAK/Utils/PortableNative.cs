using System;

namespace CTFAK.Utils
{
    // Managed versions of the Decrypter DLL exports, for platforms where that
    // Windows DLL cannot load. Ported from the C++ sources of the native helper
    // (wrapper.cpp, encryption.cpp, tinflate.c) and kept byte-for-byte compatible.
    public static class PortableNative
    {
        public static bool Enabled => Environment.OSVersion.Platform != PlatformID.Win32NT;

        // Strings reach make_key as ANSI: characters above 0xFF become '?'.
        public static byte[] Ansi(string s)
        {
            if (s == null) return new byte[0];
            var bytes = new byte[s.Length];
            for (int i = 0; i < s.Length; i++)
                bytes[i] = s[i] <= 0xFF ? (byte) s[i] : (byte) '?';
            var end = Array.IndexOf(bytes, (byte) 0);
            if (end >= 0) Array.Resize(ref bytes, end);
            return bytes;
        }

        public static byte[] MakeKey(string title, string copyright, string project, byte magicChar)
        {
            var buffer = new byte[256];
            int pos = 0;
            foreach (var part in new[] {Ansi(title), Ansi(copyright), Ansi(project)})
            {
                int n = Math.Min(part.Length, buffer.Length - pos);
                Array.Copy(part, 0, buffer, pos, n);
                pos += n;
            }
            return FinishKey(buffer, magicChar);
        }

        public static byte[] MakeKeyCombined(string data, byte magicChar)
        {
            var buffer = new byte[256];
            var bytes = Ansi(data);
            Array.Copy(bytes, buffer, Math.Min(bytes.Length, buffer.Length));
            return FinishKey(buffer, magicChar);
        }

        public static byte[] MakeKeyW(string title, string copyright, string project, byte magicChar)
        {
            var buffer = new byte[256];
            int pos = 0;
            foreach (var part in new[] {title ?? "", copyright ?? "", project ?? ""})
            {
                var bytes = new byte[part.Length * 2];
                for (int i = 0; i < part.Length; i++)
                {
                    bytes[2 * i] = (byte) (part[i] & 0xFF);
                    bytes[2 * i + 1] = (byte) (part[i] >> 8);
                }
                int size = bytes.Length;
                if (size > 0 && bytes[size - 1] == 0) size--;
                int n = Math.Min(size, buffer.Length - pos);
                Array.Copy(bytes, 0, buffer, pos, n);
                pos += n;
            }
            for (int i = 128; i < 256; i++) buffer[i] = 0;
            int units = 0;
            while (units < 128 && (buffer[2 * units] | buffer[2 * units + 1]) != 0) units++;
            return Scramble(buffer, units * 2, magicChar);
        }

        private static byte[] FinishKey(byte[] buffer, byte magicChar)
        {
            for (int i = 128; i < 256; i++) buffer[i] = 0;
            int length = Array.IndexOf(buffer, (byte) 0);
            return Scramble(buffer, length, magicChar);
        }

        private static byte[] Scramble(byte[] buffer, int length, byte magicChar)
        {
            byte hash = magicChar;
            byte accum = magicChar;
            int i = 0;
            for (; i <= length; i++)
            {
                hash = (byte) ((hash << 7) + (hash >> 1));
                buffer[i] ^= hash;
                accum += (byte) (buffer[i] * ((hash & 1) + 2));
            }
            if (i < buffer.Length) buffer[i] = accum;
            return buffer;
        }

        public static byte[] DecodeChunk(byte[] chunk, int chunkSize, byte magicChar, byte[] key)
        {
            var output = new byte[chunkSize];
            Array.Copy(chunk, output, Math.Min(chunkSize, chunk.Length));
            var table = new int[256];
            if (BuildTable(table, key, magicChar)) Transform(table, output);
            return output;
        }

        private static byte KeyAt(byte[] key, int index) => index < key.Length ? key[index] : (byte) 0;

        private static bool BuildTable(int[] table, byte[] key, byte magicChar)
        {
            for (int i = 0; i < 256; i++) table[i] = i;
            int keyPos = 0;
            byte accum = magicChar;
            byte hash = magicChar;
            byte swap = 0;
            bool firstPass = true;
            bool valid = false;
            int signedMagic = (sbyte) magicChar;
            for (int i = 0; i < 256; i++)
            {
                hash = (byte) ((hash << 7) + (hash >> 1));
                if (firstPass) accum += (byte) (((hash & 1) + 2) * KeyAt(key, keyPos));
                byte mixed = (byte) (hash ^ KeyAt(key, keyPos));
                if (hash == KeyAt(key, keyPos))
                {
                    if (firstPass) valid = accum == KeyAt(key, keyPos + 1);
                    hash = (byte) ((signedMagic >> 1) + (signedMagic << 7));
                    keyPos = 0;
                    firstPass = false;
                    mixed = (byte) (hash ^ KeyAt(key, 0));
                }
                int value = table[i];
                swap += (byte) (mixed + value);
                table[i] = table[swap];
                keyPos++;
                table[swap] = value;
            }
            return valid;
        }

        private static void Transform(int[] table, byte[] data)
        {
            int i1 = 0, i2 = 0;
            for (int i = 0; i < data.Length; i++)
            {
                i1 = (i1 + 1) & 0xFF;
                int a = table[i1];
                i2 = (i2 + a) & 0xFF;
                int b = table[i2];
                table[i1] = b;
                table[i2] = a;
                data[i] ^= (byte) table[(byte) (a + b)];
            }
        }

        public static uint GenChecksum(string name, string password)
        {
            const string salt = "mqojhm:qskjhdsmkjsmkdjhq\u0063clkcdhdlkjhd";
            int result = 0x3939;
            foreach (char c in name ?? "")
            {
                if (c == 0) break;
                result += (short) c ^ 0x7FFF;
            }
            int saltPos = 0;
            foreach (char c in password ?? "")
            {
                if (c == 0) break;
                ushort mixed = (ushort) (salt[saltPos] + (c ^ 0xC3C3));
                result += mixed ^ 0xF3F3;
                saltPos = saltPos + 1 < salt.Length ? saltPos + 1 : 0;
            }
            return unchecked((uint) result);
        }

        // decompressOld: returns the number of source bytes read, or the
        // number of bytes written when the stream is damaged.
        public static int DecompressOld(byte[] source, int sourceSize, byte[] output, int outputSize)
        {
            var inflater = new OldInflater(source, output);
            int read = inflater.Run();
            return read > 0 ? read : inflater.Written;
        }

        private class OldInflater
        {
            private class Tree
            {
                public readonly ushort[] Table = new ushort[16];
                public readonly ushort[] Trans = new ushort[288];
            }

            private static readonly byte[] CodeLengthOrder =
                {18, 17, 16, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};

            private static readonly Tree FixedLengths = new Tree();
            private static readonly Tree FixedDistances = new Tree();
            private static readonly byte[] LengthBits = new byte[30];
            private static readonly ushort[] LengthBase = new ushort[30];
            private static readonly byte[] DistBits = new byte[30];
            private static readonly ushort[] DistBase = new ushort[30];

            static OldInflater()
            {
                for (int i = 0; i < 7; i++) FixedLengths.Table[i] = 0;
                FixedLengths.Table[7] = 24;
                FixedLengths.Table[8] = 152;
                FixedLengths.Table[9] = 112;
                for (int i = 0; i < 24; i++) FixedLengths.Trans[i] = (ushort) (256 + i);
                for (int i = 0; i < 144; i++) FixedLengths.Trans[24 + i] = (ushort) i;
                for (int i = 0; i < 8; i++) FixedLengths.Trans[24 + 144 + i] = (ushort) (280 + i);
                for (int i = 0; i < 112; i++) FixedLengths.Trans[24 + 144 + 8 + i] = (ushort) (144 + i);
                FixedDistances.Table[5] = 32;
                for (int i = 0; i < 32; i++) FixedDistances.Trans[i] = (ushort) i;
                BuildBitsBase(LengthBits, LengthBase, 4, 3);
                BuildBitsBase(DistBits, DistBase, 2, 1);
                LengthBits[28] = 0;
                LengthBase[28] = 258;
            }

            private static void BuildBitsBase(byte[] bits, ushort[] bases, int delta, int first)
            {
                for (int i = 0; i < delta; i++) bits[i] = 0;
                for (int i = 0; i < 30 - delta; i++) bits[i + delta] = (byte) (i / delta);
                int sum = first;
                for (int i = 0; i < 30; i++)
                {
                    bases[i] = (ushort) sum;
                    sum += 1 << bits[i];
                }
            }

            private readonly byte[] _source;
            private readonly byte[] _dest;
            private int _sourcePos;
            private uint _tag;
            private int _bitCount;
            public int Written;

            public OldInflater(byte[] source, byte[] dest)
            {
                _source = source;
                _dest = dest;
            }

            public int Run()
            {
                try
                {
                    bool final;
                    do
                    {
                        uint type = ReadBits(3, 0);
                        final = GetBit() != 0;
                        switch (type)
                        {
                            case 7:
                                StoredBlock();
                                break;
                            case 5:
                                BlockData(FixedLengths, FixedDistances);
                                break;
                            case 6:
                                var lengths = new Tree();
                                var distances = new Tree();
                                DecodeTrees(lengths, distances);
                                BlockData(lengths, distances);
                                break;
                            default:
                                return -1;
                        }
                    } while (!final);
                    return _sourcePos;
                }
                catch (IndexOutOfRangeException)
                {
                    return -1;
                }
            }

            private int GetBit()
            {
                if (_bitCount-- == 0)
                {
                    _tag = _source[_sourcePos++];
                    _bitCount = 7;
                }
                int bit = (int) (_tag & 1);
                _tag >>= 1;
                return bit;
            }

            private uint ReadBits(int count, int bases)
            {
                uint value = 0;
                uint limit = 1u << count;
                for (uint mask = 1; mask < limit; mask *= 2)
                    if (GetBit() != 0) value += mask;
                return value + (uint) bases;
            }

            private int DecodeSymbol(Tree tree)
            {
                int sum = 0, cur = 0, len = 0;
                do
                {
                    cur = 2 * cur + GetBit();
                    ++len;
                    sum += tree.Table[len];
                    cur -= tree.Table[len];
                } while (cur >= 0);
                return tree.Trans[sum + cur];
            }

            private static void BuildTree(Tree tree, byte[] lengths, int offset, int count)
            {
                var offs = new ushort[16];
                for (int i = 0; i < 16; i++) tree.Table[i] = 0;
                for (int i = 0; i < count; i++) tree.Table[lengths[offset + i]]++;
                tree.Table[0] = 0;
                int sum = 0;
                for (int i = 0; i < 16; i++)
                {
                    offs[i] = (ushort) sum;
                    sum += tree.Table[i];
                }
                for (int i = 0; i < count; i++)
                    if (lengths[offset + i] != 0) tree.Trans[offs[lengths[offset + i]]++] = (ushort) i;
            }

            private void DecodeTrees(Tree lengthTree, Tree distTree)
            {
                var lengths = new byte[288 + 32];
                var codeTree = new Tree();
                int hlit = (int) ReadBits(5, 257);
                int hdist = (int) ReadBits(5, 1);
                int hclen = (int) ReadBits(4, 4);
                for (int i = 0; i < hclen; i++) lengths[CodeLengthOrder[i]] = (byte) ReadBits(3, 0);
                BuildTree(codeTree, lengths, 0, 19);
                for (int num = 0; num < hlit + hdist;)
                {
                    int sym = DecodeSymbol(codeTree);
                    switch (sym)
                    {
                        case 16:
                            byte prev = lengths[num - 1];
                            for (uint n = ReadBits(2, 3); n > 0; n--) lengths[num++] = prev;
                            break;
                        case 17:
                            for (uint n = ReadBits(3, 3); n > 0; n--) lengths[num++] = 0;
                            break;
                        case 18:
                            for (uint n = ReadBits(7, 11); n > 0; n--) lengths[num++] = 0;
                            break;
                        default:
                            lengths[num++] = (byte) sym;
                            break;
                    }
                }
                BuildTree(lengthTree, lengths, 0, hlit);
                BuildTree(distTree, lengths, hlit, hdist);
            }

            private void BlockData(Tree lengthTree, Tree distTree)
            {
                while (true)
                {
                    int sym = DecodeSymbol(lengthTree);
                    if (sym == 256) return;
                    if (sym < 256)
                    {
                        _dest[Written++] = (byte) sym;
                        continue;
                    }
                    sym -= 257;
                    int length = (int) ReadBits(LengthBits[sym], LengthBase[sym]);
                    int dist = DecodeSymbol(distTree);
                    int offs = (int) ReadBits(DistBits[dist], DistBase[dist]);
                    for (int i = 0; i < length; i++)
                    {
                        _dest[Written] = _dest[Written - offs];
                        Written++;
                    }
                }
            }

            private void StoredBlock()
            {
                int length = _source[_sourcePos + 1] * 256 + _source[_sourcePos];
                _sourcePos += 2;
                for (int i = 0; i < length; i++) _dest[Written++] = _source[_sourcePos++];
                _bitCount = 0;
            }
        }
    }
}
