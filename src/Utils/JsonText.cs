using System.Text;
namespace IR_Collect.Utils
{
    internal static class JsonText
    {
        /// <summary>
        /// Escapes a string for a JSON string literal. Control characters, U+2028/U+2029 and unpaired surrogates
        /// become \uXXXX, so the text survives a UTF-8 file unchanged (an unpaired surrogate would turn into U+FFFD).
        /// </summary>
        internal static string EscapeString(string value)
        {
            if (string.IsNullOrEmpty(value)) return "";
            var result = new StringBuilder(value.Length);
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                switch (c)
                {
                    case '\\': result.Append("\\\\"); break;
                    case '"': result.Append("\\\""); break;
                    case '\b': result.Append("\\b"); break;
                    case '\f': result.Append("\\f"); break;
                    case '\n': result.Append("\\n"); break;
                    case '\r': result.Append("\\r"); break;
                    case '\t': result.Append("\\t"); break;
                    default:
                        if (char.IsHighSurrogate(c) && i + 1 < value.Length && char.IsLowSurrogate(value[i + 1]))
                        {
                            result.Append(c).Append(value[i + 1]);
                            i++;
                        }
                        else if (c < 0x20 || c == '\u2028' || c == '\u2029' || char.IsSurrogate(c))
                            result.Append("\\u").Append(((int)c).ToString("x4"));
                        else result.Append(c);
                        break;
                }
            }
            return result.ToString();
        }
    }
}
