using System;
using System.Globalization;
using System.Text;

namespace IR_Collect.Analysis
{
    internal static class UntrustedText
    {
        public static string SanitizeUtf8String(string decoded)
        {
            if (string.IsNullOrEmpty(decoded))
                return "";
            StringBuilder builder = null;
            for (int i = 0; i < decoded.Length; i++)
            {
                char ch = decoded[i];
                if (char.IsHighSurrogate(ch) && i + 1 < decoded.Length && char.IsLowSurrogate(decoded[i + 1]))
                {
                    if (IsReplacedCategory(CharUnicodeInfo.GetUnicodeCategory(decoded, i)))
                    {
                        if (builder == null)
                        {
                            builder = new StringBuilder();
                            builder.Append(decoded, 0, i);
                        }
                        builder.Append('\uFFFD');
                    }
                    else if (builder != null)
                    {
                        builder.Append(ch);
                        builder.Append(decoded[i + 1]);
                    }
                    i++;
                    continue;
                }
                if (ShouldReplaceChar(ch))
                {
                    if (builder == null)
                    {
                        builder = new StringBuilder();
                        builder.Append(decoded, 0, i);
                    }
                    builder.Append('\uFFFD');
                }
                else if (builder != null)
                {
                    builder.Append(ch);
                }
            }
            return builder != null ? builder.ToString() : decoded;
        }

        public static string Clip(string value, int maxChars)
        {
            if (string.IsNullOrEmpty(value) || value.Length <= maxChars)
                return value ?? "";
            return value.Substring(0, maxChars);
        }

        private static bool ShouldReplaceChar(char ch)
        {
            return IsReplacedCategory(char.GetUnicodeCategory(ch));
        }

        private static bool IsReplacedCategory(UnicodeCategory category)
        {
            return category == UnicodeCategory.Control ||
                category == UnicodeCategory.Format ||
                category == UnicodeCategory.LineSeparator ||
                category == UnicodeCategory.ParagraphSeparator;
        }
    }
}