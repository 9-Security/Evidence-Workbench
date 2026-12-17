#if INCLUDE_TESTS
using System.IO;
using System.Text;
using System.Runtime.Serialization.Json;
using IR_Collect.Utils;
namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool JsonText_roundtrip()
        {
            string original = "\t\u0000\u001f\u0007\r\n\"\\\u2028\u2029\u00e9\u4e2d\b\f";
            for (int i = 0; i < 32; i++) original += (char)i;
            string escaped = JsonText.EscapeString(original);
            foreach (char c in escaped) if (c < 0x20) return false;
            var parser = new DataContractJsonSerializer(typeof(string));
            using (var stream = new MemoryStream(Encoding.UTF8.GetBytes("\"" + escaped + "\"")))
                return (string)parser.ReadObject(stream) == original;
        }
        private static bool JsonText_contract()
        {
            return JsonText.EscapeString(null) == "" && JsonText.EscapeString("") == ""
                && JsonText.EscapeString("\b\f\n\r\t\"\\") == "\\b\\f\\n\\r\\t\\\"\\\\"
                && JsonText.EscapeString("\u0000\u0007\u001f\u2028\u2029") == "\\u0000\\u0007\\u001f\\u2028\\u2029"
                && JsonText.EscapeString("\u00e9\u4e2d\ud800\udfff") == "\u00e9\u4e2d\ud800\udfff"
                && JsonText.EscapeString("A\ud800B\udc00C\ud83d") == "A\\ud800B\\udc00C\\ud83d"
                && JsonText_survives_utf8("x\ud800y\udc00z\ud83d\ude00");
        }

        // Write the escaped literal as a UTF-8 file would, read it back and parse it: the original must return.
        private static bool JsonText_survives_utf8(string original)
        {
            byte[] bytes = new UTF8Encoding(false).GetBytes("\"" + JsonText.EscapeString(original) + "\"");
            var parser = new DataContractJsonSerializer(typeof(string));
            using (var stream = new MemoryStream(bytes))
                return (string)parser.ReadObject(stream) == original;
        }
    }
}
#endif
