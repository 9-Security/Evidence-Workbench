using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace IR_Collect.Utils.ShellItems
{
    internal enum ShellItemKind
    {
        Unknown = 0,
        RootFolder = 1,
        Volume = 2,
        FileEntry = 3,
        NetworkLocation = 4,
        Uri = 5,
        ControlPanel = 6,
        Delegate = 7,
        PropertyView = 8,
        ZipContents = 9
    }

    internal sealed class ShellItemDecodeResult
    {
        internal string Segment;
        internal ShellItemKind Kind;
        internal string Note;
        internal bool HasControlChar;
        internal bool Truncated;
        internal bool FileSystemEligible;
        /// <summary>Set by URI items whose string has no terminator inside the item (the text may be cut off).</summary>
        internal bool Unterminated;
        /// <summary>Set by ANSI URI items with bytes outside printable ASCII, which Segment shows as '?' (the text is not the stored one).</summary>
        internal bool Lossy;
        internal bool HasCreatedTime;
        internal DateTime CreatedLocal;
        internal bool HasAccessedTime;
        internal DateTime AccessedLocal;
    }

    internal static class ShellItemHelpers
    {
        internal const int MaxSegmentChars = 1024;

        private static readonly Guid UserProfileGuid1 = new Guid("59031A47-3F72-44A7-89C5-5595FE6B30EE");
        private static readonly Guid UserProfileGuid2 = new Guid("5E6C858F-0E22-4760-9AFE-EA3317B67173");

        private static readonly Dictionary<Guid, string> KnownRootFolders = new Dictionary<Guid, string>
        {
            { new Guid("20D04FE0-3AEA-1069-A2D8-08002B30309D"), "My Computer" },
            { new Guid("645FF040-5081-101B-9F08-00AA002F954E"), "Recycle Bin" },
            { new Guid("871C5380-42A0-1069-A2EA-08002B30309D"), "The Internet" },
            { new Guid("F02C1A0D-BE21-4350-88B0-7367FC96EF3C"), "Network" },
            { new Guid("208D2C60-3AEA-1069-A2D7-08002B30309D"), "My Network Places" },
            { new Guid("26EE0668-A00A-44D7-9371-BEB064C98683"), "Control Panel" },
            { new Guid("031E4825-7B94-4DC3-B131-E946B44C8DD5"), "Libraries" },
            { new Guid("B4BFCC3A-DB2C-424C-B029-7FE99A87C641"), "Desktop" },
            { new Guid("D3162B92-9365-467A-956B-92703ACA08AF"), "Documents" },
            { new Guid("374DE290-123F-4565-9164-39C4925E467B"), "Downloads" },
            { new Guid("088E3905-0323-4B02-9826-5D99428E115F"), "Downloads" },
            { new Guid("1CF1260C-4DD0-4EBB-811F-33C572699FDE"), "Music" },
            { new Guid("3ADD1653-EB32-4CB0-BBD7-DFA0ABB5ACCA"), "Pictures" },
            { new Guid("A0953C92-50DC-43BF-BE83-3742FED03C9C"), "Videos" },
            { new Guid("24AD3AD4-A569-4530-98E1-AB02F9417AA8"), "Pictures" },
            { new Guid("F86FA3AB-70D2-4FC7-9C99-FCBF05467F3A"), "Videos" },
            { new Guid("3DFDF296-DBEC-4FB4-81D1-6A3438BCF4DE"), "Music" },
            { new Guid("679F85CB-0220-4080-B29B-5540CC05AAB6"), "Quick Access" },
            { new Guid("22877A6D-37A1-461A-91B0-DBDA5AAEBC99"), "Recent Places" },
            { new Guid("2112AB0A-C86A-4FFE-A368-0DE96E47012E"), "Music Library" },
            { new Guid("A990AE9F-A03B-4E80-94BC-9912D7504104"), "Pictures Library" },
            { new Guid("491E922F-5643-4AF4-A7EB-4E7A138D8174"), "Videos Library" },
            { new Guid("7B0DB17D-9CD2-4A93-9733-46CC89022E7C"), "Documents Library" }
        };

        private static readonly Dictionary<Guid, string> KnownControlPanelItems = new Dictionary<Guid, string>
        {
            { new Guid("36EEF7DB-88AD-4E81-AD49-0E313F0C35F8"), "Windows Update" },
            { new Guid("ED834ED6-4B5A-4BFE-8F11-A626DCB6A921"), "Personalization" },
            { new Guid("C555438B-3C23-4769-A71F-B6D3D9B6053A"), "Display" },
            { new Guid("BB06C0E4-D293-4F75-8A90-CB05B6477EEE"), "System" },
            { new Guid("60632754-C523-4B62-B45C-4172DA012619"), "User Accounts" },
            { new Guid("7B81BE6A-CE2B-4676-A29E-EB907A5126C5"), "Programs and Features" },
            { new Guid("D9EF8727-CAC2-4E60-809E-86F80A666C91"), "BitLocker Drive Encryption" },
            { new Guid("BB64F8A7-BEE7-4E1A-AB8D-7D8273F7FDB6"), "Action Center" },
            { new Guid("8E908FC9-BECC-40F6-915B-F4CA0E70D03D"), "Network and Sharing Center" },
            { new Guid("4026492F-2F69-46B8-B9BF-5654FC07E423"), "Windows Firewall" },
            { new Guid("05D7B0F4-2121-4EFF-BF6B-ED3F69B894D9"), "Notification Area Icons" },
            { new Guid("025A5937-A6BE-4686-A844-36FE4BEC8B6D"), "Power Options" },
            { new Guid("7007ACC7-3202-11D1-AAD2-00805FC1270E"), "Network Connections" }
        };

        internal static string ResolveControlPanelItemName(Guid guid)
        {
            string known;
            if (KnownControlPanelItems.TryGetValue(guid, out known))
                return known;
            return FormatGuid(guid);
        }

        internal static string ResolveControlPanelCategoryName(uint id)
        {
            switch (id)
            {
                case 0u: return "All Control Panel Items";
                case 1u: return "Appearance and Personalization";
                case 2u: return "Hardware and Sound";
                case 3u: return "Network and Internet";
                case 4u: return "Sound, Speech and Audio Devices";
                case 5u: return "System and Security";
                case 6u: return "Clock, Language, and Region";
                case 7u: return "Ease of Access";
                case 8u: return "Programs";
                case 9u: return "User Accounts and Family Safety";
                case 10u: return "Security Center";
                case 11u: return "Mobile PC";
                default: return "Category " + id.ToString(CultureInfo.InvariantCulture);
            }
        }

        internal static string ResolveRootFolderName(Guid guid, string userProfile)
        {
            if (guid == UserProfileGuid1 || guid == UserProfileGuid2)
            {
                if (!string.IsNullOrWhiteSpace(userProfile))
                    return BoundAndSanitize(@"Users\" + userProfile.Trim(), MaxSegmentChars);
                return "User Folder";
            }

            string known;
            if (KnownRootFolders.TryGetValue(guid, out known))
                return known;
            return FormatGuid(guid);
        }

        internal static string FormatGuid(Guid guid)
        {
            return guid.ToString("B").ToUpperInvariant();
        }

        internal static ushort ReadUInt16LE(byte[] data, int offset)
        {
            return (ushort)(data[offset] | (data[offset + 1] << 8));
        }

        internal static uint ReadUInt32LE(byte[] data, int offset)
        {
            return (uint)data[offset] |
                ((uint)data[offset + 1] << 8) |
                ((uint)data[offset + 2] << 16) |
                ((uint)data[offset + 3] << 24);
        }

        internal static bool TryReadGuid(byte[] data, int offset, int end, out Guid guid)
        {
            guid = Guid.Empty;
            if (offset < 0 || end < offset || end - offset < 16)
                return false;
            var buf = new byte[16];
            Buffer.BlockCopy(data, offset, buf, 0, 16);
            guid = new Guid(buf);
            return true;
        }

        internal static bool TryDecodeFatDateTime(byte[] data, int offset, int end, out DateTime localTime)
        {
            localTime = DateTime.MinValue;
            if (offset < 0 || end < offset || end - offset < 4)
                return false;

            ushort dosDate = ReadUInt16LE(data, offset);
            ushort dosTime = ReadUInt16LE(data, offset + 2);
            if (dosDate == 0)
                return false;

            int day = dosDate & 0x1F;
            int month = (dosDate >> 5) & 0x0F;
            int year = 1980 + ((dosDate >> 9) & 0x7F);
            int second = (dosTime & 0x1F) * 2;
            int minute = (dosTime >> 5) & 0x3F;
            int hour = (dosTime >> 11) & 0x1F;

            if (year < 1980 || year > 2100 || month < 1 || month > 12)
                return false;
            int maxDay = DateTime.DaysInMonth(year, month);
            if (day < 1 || day > maxDay || hour > 23 || minute > 59 || second > 59)
                return false;

            localTime = new DateTime(year, month, day, hour, minute, second, DateTimeKind.Unspecified);
            return true;
        }

        internal static string ReadAsciiString(
            byte[] data,
            int start,
            int end,
            int maxChars,
            out int afterTerminator,
            out bool foundTerminator,
            out bool allPrintableAscii,
            out bool hasControlChar,
            out bool truncated)
        {
            foundTerminator = false;
            allPrintableAscii = true;
            hasControlChar = false;
            truncated = false;
            afterTerminator = end;
            if (start < 0 || start >= end)
                return "";

            int nulPos = end;
            for (int i = start; i < end; i++)
            {
                byte b = data[i];
                if (b == 0)
                {
                    nulPos = i;
                    foundTerminator = true;
                    afterTerminator = i + 1;
                    break;
                }
                if (b < 0x20 || b > 0x7E)
                {
                    allPrintableAscii = false;
                    if (b < 0x20 || b == 0x7F || (b >= 0x80 && b <= 0x9F))
                        hasControlChar = true;
                }
            }

            int totalLen = nulPos - start;
            if (totalLen > maxChars)
                truncated = true;

            int len = Math.Min(totalLen, maxChars);
            if (len <= 0)
                return "";

            var chars = new char[len];
            for (int i = 0; i < len; i++)
            {
                byte b = data[start + i];
                chars[i] = (b >= 0x20 && b <= 0x7E) ? (char)b : '?';
            }
            return new string(chars);
        }

        internal static string ReadUtf16String(
            byte[] data,
            int start,
            int end,
            int maxChars,
            out int afterTerminator,
            out bool foundTerminator,
            out bool hasControlChar,
            out bool truncated)
        {
            foundTerminator = false;
            hasControlChar = false;
            truncated = false;
            afterTerminator = end;
            if (start < 0 || end - start < 2)
                return "";

            int nulPos = start + ((end - start) & ~1);
            for (int i = start; i + 1 < end; i += 2)
            {
                if (data[i] == 0 && data[i + 1] == 0)
                {
                    nulPos = i;
                    foundTerminator = true;
                    afterTerminator = i + 2;
                    break;
                }
            }

            int charCount = (nulPos - start) >> 1;
            if (charCount <= 0)
                return "";

            var sb = new StringBuilder(Math.Min(charCount, maxChars));
            int idx = 0;
            for (; idx < charCount && sb.Length < maxChars; idx++)
            {
                int off = start + (idx << 1);
                char ch = (char)(data[off] | (data[off + 1] << 8));
                if (char.IsHighSurrogate(ch))
                {
                    if (idx + 1 < charCount)
                    {
                        int nextOff = start + ((idx + 1) << 1);
                        char low = (char)(data[nextOff] | (data[nextOff + 1] << 8));
                        if (char.IsLowSurrogate(low))
                        {
                            if (sb.Length + 2 > maxChars)
                                break;
                            UnicodeCategory pairCat = CharUnicodeInfo.GetUnicodeCategory(new string(new[] { ch, low }), 0);
                            if (IsUnsafeCategory(pairCat))
                            {
                                hasControlChar = true;
                                sb.Append('\uFFFD');
                            }
                            else
                            {
                                sb.Append(ch);
                                sb.Append(low);
                            }
                            idx++;
                            continue;
                        }
                    }
                    hasControlChar = true;
                    sb.Append('\uFFFD');
                }
                else if (char.IsLowSurrogate(ch) || IsUnsafeChar(ch))
                {
                    hasControlChar = true;
                    sb.Append('\uFFFD');
                }
                else
                {
                    sb.Append(ch);
                }
            }
            if (idx < charCount)
                truncated = true;
            return sb.ToString();
        }

        internal static bool ContainsUnsafeChar(string text)
        {
            if (string.IsNullOrEmpty(text))
                return false;
            for (int i = 0; i < text.Length; i++)
            {
                char ch = text[i];
                if (char.IsHighSurrogate(ch) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
                {
                    if (IsUnsafeCategory(CharUnicodeInfo.GetUnicodeCategory(text, i)))
                        return true;
                    i++;
                    continue;
                }
                if (char.IsSurrogate(ch) || IsUnsafeChar(ch))
                    return true;
            }
            return false;
        }

        internal static string BoundAndSanitize(string text, int maxChars)
        {
            if (string.IsNullOrEmpty(text))
                return "";

            var sb = new StringBuilder(Math.Min(text.Length, maxChars));
            for (int i = 0; i < text.Length && sb.Length < maxChars; i++)
            {
                char ch = text[i];
                if (char.IsHighSurrogate(ch) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
                {
                    if (sb.Length + 2 > maxChars)
                        break;
                    UnicodeCategory pairCat = CharUnicodeInfo.GetUnicodeCategory(text, i);
                    if (IsUnsafeCategory(pairCat))
                        sb.Append('\uFFFD');
                    else
                    {
                        sb.Append(ch);
                        sb.Append(text[i + 1]);
                    }
                    i++;
                    continue;
                }
                if (char.IsSurrogate(ch) || IsUnsafeChar(ch))
                    sb.Append('\uFFFD');
                else
                    sb.Append(ch);
            }
            return sb.ToString();
        }

        private static bool IsUnsafeChar(char ch)
        {
            return IsUnsafeCategory(char.GetUnicodeCategory(ch));
        }

        private static bool IsUnsafeCategory(UnicodeCategory category)
        {
            return category == UnicodeCategory.Control ||
                category == UnicodeCategory.Format ||
                category == UnicodeCategory.LineSeparator ||
                category == UnicodeCategory.ParagraphSeparator;
        }
    }
}
