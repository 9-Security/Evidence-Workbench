using System;
using System.IO;
using System.Diagnostics;
using System.Collections.Generic;
using System.Text;
using System.Linq;
using IR_Collect.Utils;
namespace IR_Collect.Collectors
{
    public static partial class SystemCollector
    {
        // OBJ_DONT_REPARSE (0x1000) needs Windows 10 1607 or later; older versions reject it with STATUS_INVALID_PARAMETER.
        // 0 = not probed, 1 = supported, 2 = rejected: then the path is walked component by component relative to the
        // previous handle (OpenModuleHandleChecked), so links are still refused. Probed once per process.
        private static int dontReparseSupport;
#if INCLUDE_TESTS
        internal static bool ForceNoDontReparseForTest;
#endif
        private const uint StatusInvalidParameter = 0xC000000D, StatusReparseEncountered = 0xC000050B;
        private static bool DontReparseRejected
        {
            get
            {
#if INCLUDE_TESTS
                if (ForceNoDontReparseForTest) return true;
#endif
                return System.Threading.Thread.VolatileRead(ref dontReparseSupport) == 2;
            }
        }
        private static Microsoft.Win32.SafeHandles.SafeFileHandle OpenModuleHandle(string path, bool component, out string status, out uint result, bool metadataOnly = false, bool allowShareWrite = false)
        {
            if (!DontReparseRejected)
            {
                var h = OpenModuleHandleRaw(path, component, out status, out result, metadataOnly, allowShareWrite, 0x1040);
                if (result != StatusInvalidParameter || !ProbeDontReparseRejected()) return h;
            }
            return OpenModuleHandleChecked(path, component, out status, out result, metadataOnly, allowShareWrite);
        }
        // Probes a fixed local folder, never the requested path: a plain open of that path could follow a link.
        private static bool ProbeDontReparseRejected()
        {
            int state = System.Threading.Thread.VolatileRead(ref dontReparseSupport);
            if (state != 0) return state == 2;
            string folder = Environment.SystemDirectory, ignored;
            uint withFlag, plain;
            using (OpenModuleHandleRaw(folder, true, out ignored, out withFlag, false, false, 0x1040)) { }
            int next = 1;
            if (withFlag == StatusInvalidParameter)
            {
                using (OpenModuleHandleRaw(folder, true, out ignored, out plain, false, false, 0x40)) { }
                if (plain == 0) next = 2;
            }
            if (System.Threading.Interlocked.CompareExchange(ref dontReparseSupport, next, 0) == 0 && next == 2)
                Logger.Warning("OBJ_DONT_REPARSE is not supported on this Windows version; links are refused by checking each path component.");
            return System.Threading.Thread.VolatileRead(ref dontReparseSupport) == 2;
        }
        // Windows before 10 1607: no open by full path at all. The volume root is opened, then each component relative
        // to the previous component's handle with FILE_OPEN_REPARSE_POINT, so a link is never followed and the volume
        // cannot change; a name-surrogate component (junction, symlink, mount point) is refused, and so is any reparse
        // point on the final file when its data is read.
        private static Microsoft.Win32.SafeHandles.SafeFileHandle OpenModuleHandleChecked(string path, bool component, out string status, out uint result, bool metadataOnly, bool allowShareWrite)
        {
            result = StatusReparseEncountered;
            status = "Redirected-NotRead";
            if (path == null || path.Length < 3 || !char.IsLetter(path[0]) || path[1] != ':' || path[2] != '\\') return null;
            string[] parts = path.Substring(3).Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            var current = NtOpenModule(null, @"\??\" + path.Substring(0, 3), 0x100080u, 7u, 0x204021u, 0x40, out result);
            if (current == null) { status = ModuleOpenStatus(result); return null; }
            string volume = ModuleFinalPath(current);
            if (!ValidModuleFinalPath(volume + @"\")) { current.Dispose(); result = StatusReparseEncountered; return null; }
            volume = volume.TrimEnd('\\');
            try
            {
                if (parts.Length == 0)
                {
                    if (!component) { result = 0xC00000BA; status = "Unreadable"; return null; }
                    var root = current; current = null; result = 0; status = "Unreadable"; return root;
                }
                for (int i = 0; i < parts.Length - 1; i++)
                {
                    var next = NtOpenModule(current, parts[i], 0x100080u, 7u, 0x204021u, 0x40, out result);
                    if (next == null) { status = ModuleOpenStatus(result); return null; }
                    current.Dispose();
                    current = next;
                    var tag = ModuleTag(current);
                    if ((tag.Attributes & 0x400) != 0 && ModuleNameSurrogate(tag.Tag)) { result = StatusReparseEncountered; status = "Redirected-NotRead"; return null; }
                }
                return OpenFinalRelative(current, parts[parts.Length - 1], path, volume, component, metadataOnly, allowShareWrite, out status, out result);
            }
            finally { if (current != null) current.Dispose(); }
        }
        private static Microsoft.Win32.SafeHandles.SafeFileHandle OpenFinalRelative(Microsoft.Win32.SafeHandles.SafeFileHandle parent, string name, string path, string volume, bool component, bool metadataOnly, bool allowShareWrite, out string status, out uint result)
        {
            status = "Redirected-NotRead";
            // Look at the last name itself first: a junction there is a link even where the real open would fail
            // because the object is a directory. A component open returns the link itself for the caller to resolve.
            using (var probe = NtOpenModule(parent, name, 0x100080u, 7u, 0x204020u, 0x40, out result))
            {
                if (probe == null) { status = ModuleOpenStatus(result); return null; }
                var tag = ModuleTag(probe);
                if (!component && (tag.Attributes & 0x400) != 0 && ModuleNameSurrogate(tag.Tag)) { result = StatusReparseEncountered; return null; }
            }
            uint access = (component || metadataOnly) ? 0x100080u : 0x80100000u;
            uint share = (component || metadataOnly) ? 7u : (allowShareWrite ? 3u : 1u);
            var h = NtOpenModule(parent, name, access, share, component ? 0x204020u : 0x200060u, 0x40, out result);
            if (h == null) { status = ModuleOpenStatus(result); return null; }
            try
            {
                var info = ModuleTag(h);
                bool reparse = (info.Attributes & 0x400) != 0;
                // The data of a reparse point opened as itself is not the file's content: refuse it when reading data.
                bool refused = reparse && (ModuleNameSurrogate(info.Tag) ? !component : !(component || metadataOnly));
                string final = ModuleFinalPath(h);
                if (refused || final == null || !final.StartsWith(volume + @"\", StringComparison.OrdinalIgnoreCase) || !FinalPathMatches(final, path))
                {
                    result = StatusReparseEncountered;
                    status = "Redirected-NotRead";
                    return null;
                }
                status = "Unreadable"; // as OpenModuleHandleRaw leaves it on success
                var opened = h;
                h = null;
                return opened;
            }
            finally
            {
                // Also when ModuleTag or the final-path query throws.
                if (h != null) h.Dispose();
            }
        }
    }
}
