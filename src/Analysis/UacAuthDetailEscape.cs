using System.Globalization;
using System.Text;

namespace IR_Collect.Analysis
{
    internal static class UacAuthDetailEscape
    {
        public static string EscapeKey(string key)
        {
            return EscapeToken(key);
        }

        public static string EscapeValue(string value)
        {
            return EscapeToken(value);
        }

        private static string EscapeToken(string value)
        {
            if (string.IsNullOrEmpty(value))
                return "";
            if (value.IndexOf('%') < 0 && value.IndexOf('|') < 0 && value.IndexOf(';') < 0 && value.IndexOf('=') < 0)
                return value;
            var sb = new StringBuilder(value.Length);
            for (int i = 0; i < value.Length; i++)
            {
                char ch = value[i];
                if (ch == '%' || ch == '|' || ch == ';' || ch == '=')
                {
                    sb.Append('%');
                    sb.Append(((int)ch).ToString("X2", CultureInfo.InvariantCulture));
                }
                else
                    sb.Append(ch);
            }
            return sb.ToString();
        }
    }
}