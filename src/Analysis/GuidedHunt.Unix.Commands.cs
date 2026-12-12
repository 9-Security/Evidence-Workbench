using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using IR_Collect.Analysis.Correlation;

namespace IR_Collect.Analysis
{
    public static partial class GuidedHuntPack
    {
        private static readonly string[] ShadowPaths = { "/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-" };
        private static readonly string[] ContentReaders = {
            "cat", "tac", "head", "tail", "less", "more", "nl", "od", "xxd", "hexdump", "strings", "base64", "cp", "dd", "tar", "rsync", "scp",
            "awk", "gawk", "mawk", "sed", "grep", "egrep", "fgrep", "cut", "vi", "vim", "nano", "view", "unshadow", "john" };
        private static readonly string[] ReconScripts = { "linenum.sh", "lse.sh", "les.sh", "pspy", "pspy32", "pspy64", "unix-privesc-check" };
        private static readonly string[] ShellEscapePrograms = {
            "less", "more", "man", "vi", "vim", "view", "nano", "ed", "find", "awk", "gawk", "mawk", "perl", "ruby", "lua", "tar", "zip", "git",
            "dmesg", "journalctl", "systemctl", "mysql", "ftp", "gdb", "nmap" };
        private static readonly string[] BackupFolders = { "/var/backups", "/backup", "/backups", "/.snapshots", "/snapshots" };
        private static readonly string[] SecurityServices = {
            "auditd", "rsyslog", "rsyslogd", "syslog-ng", "systemd-journald", "falco", "wazuh-agent", "osqueryd", "falcon-sensor", "mdatp",
            "clamav-daemon", "clamd", "crowdsec", "fail2ban", "fail2ban-server", "apparmor", "suricata", "snort", "zeek" };
        // These signals ask a daemon to reopen its log files; log rotation sends them.
        private static readonly string[] ReopenSignals = { "HUP", "1" };
        private static readonly string[] LogDaemonSignals = { "USR1", "10", "USR2", "12" };
        private static readonly string[] LogDaemons = { "auditd", "rsyslog", "rsyslogd", "syslog-ng", "systemd-journald", "suricata" };
        private static readonly string[] LoaderValueOptions = {
            "--library-path", "--preload", "--argv0", "--audit", "--inhibit-rpath", "--glibc-hwcaps-prepend", "--glibc-hwcaps-mask" };

        private sealed class UnixCommandMatch
        {
            internal readonly List<Fact> Facts = new List<Fact>();
            // Facts that can carry a High severity: audited commands that root ran. Shell history is typed text and may be part of a document.
            internal readonly List<Fact> Firm = new List<Fact>();
            private readonly HashSet<Fact> _seen = new HashSet<Fact>();

            internal void Add(Fact fact, bool firm = true)
            {
                if (!_seen.Add(fact)) return;
                Facts.Add(fact);
                if (firm) Firm.Add(fact);
            }

            /// <summary>Executions by root come first, so that failed attempts of other users cannot push them out.</summary>
            internal List<Fact> Ordered()
            {
                var firm = new HashSet<Fact>(Firm);
                return Facts.OrderBy(f => firm.Contains(f) ? 0 : 1)
                    .ThenByDescending(f => FactTimeMetadata.HasUsableTime(f.Time) ? f.Time : DateTime.MinValue)
                    .ThenBy(f => f.Id ?? "", StringComparer.Ordinal).ToList();
            }

            internal List<string> Examples()
            {
                var examples = new List<string>();
                foreach (Fact fact in Ordered().Take(200))
                {
                    string example = FirstEntity(fact, "CommandLine");
                    if (example.Length == 0) continue;
                    example = LimitUnixLabel(QuoteUnixEvidence(example));
                    if (!examples.Contains(example)) examples.Add(example);
                    if (examples.Count == 3) break;
                }
                return examples;
            }
        }

        private sealed class UnixCommandMatches
        {
            internal readonly UnixCommandMatch Shadow = new UnixCommandMatch(), Recon = new UnixCommandMatch(), Preload = new UnixCommandMatch(),
                SshKey = new UnixCommandMatch(), Loader = new UnixCommandMatch(), LoaderLdd = new UnixCommandMatch(),
                BackupDelete = new UnixCommandMatch(), BackupPrune = new UnixCommandMatch(), SecurityStop = new UnixCommandMatch(),
                OtherStop = new UnixCommandMatch(), AccountDelete = new UnixCommandMatch();
            internal readonly List<UnixSessionEvent> Session = new List<UnixSessionEvent>();
            internal int Truncated;
        }

        private enum UnixSessionKind { EscapeProgram, RequestedShell, RootShell }

        private sealed class UnixSessionEvent
        {
            internal Fact Fact;
            internal UnixSessionKind Kind;
        }

        /// <summary>Sorted times, so that looking for a nearby event stays fast with many facts.</summary>
        private sealed class UnixTimeIndex
        {
            private readonly List<DateTime> _times;

            internal UnixTimeIndex(IEnumerable<Fact> facts)
            {
                _times = facts.Where(f => FactTimeMetadata.HasUsableTime(f.Time)).Select(f => f.Time).ToList();
                _times.Sort();
            }

            /// <summary>Zero minutes means 5 seconds, because audit and file times are rounded.</summary>
            internal bool Near(Fact fact, int minutes)
            {
                if (!FactTimeMetadata.HasUsableTime(fact.Time)) return false;
                // Ticks, because a time at the end of the calendar cannot be moved further.
                long window = minutes == 0 ? TimeSpan.FromSeconds(5).Ticks : TimeSpan.FromMinutes(minutes).Ticks;
                int i = _times.BinarySearch(new DateTime(Math.Max(DateTime.MinValue.Ticks, fact.Time.Ticks - window), fact.Time.Kind));
                if (i < 0) i = ~i;
                return i < _times.Count && _times[i].Ticks - fact.Time.Ticks <= window;
            }
        }

        private static void AddUnixCommandRules(GuidedHuntResult result, List<Fact> facts, HashSet<Fact> persistMatched)
        {
            UnixCommandMatches found = CollectUnixCommandMatches(facts);
            AddUnixShadowReadRule(result, found.Shadow);
            AddUnixReconToolRule(result, found.Recon);
            AddUnixSudoEscapeRule(result, found.Session);
            AddUnixPreloadWriteRule(result, found.Preload);
            AddUnixSshKeyWriteRule(result, found.SshKey);
            AddUnixBackgroundUnitRule(result, facts, persistMatched);
            AddUnixLoaderRule(result, found);
            AddUnixBackupDeletionRule(result, found);
            AddUnixSecurityStopRule(result, found.SecurityStop);
            AddUnixAccountDeletionRule(result, facts, found.AccountDelete);
            if (found.Truncated > 0)
                result.Notes.Add(found.Truncated.ToString(CultureInfo.InvariantCulture) + " recorded Unix command(s) were longer than the command rules read (" +
                    MaxUnixCommandInspectChars.ToString(CultureInfo.InvariantCulture) + " characters, " + MaxUnixCommandsPerText.ToString(CultureInfo.InvariantCulture) +
                    " calls) or were not recorded completely. The rest of these commands was not checked.");
        }

        private static bool TryGetUnixCommandForm(Fact fact, out UnixCommandForm form)
        {
            form = UnixCommandForm.Shell;
            if (fact == null) return false;
            if (fact.Source == "UacShellHistory") return true;
            if (fact.Source == "UacAudit" && fact.Action == "ProcessExecutionObserved")
            {
                form = UnixCommandForm.AuditArgv;
                return GetSemicolonDetailValue(fact.Details, "success", false, false) != "failure";
            }
            form = UnixCommandForm.SudoLog;
            return fact.Source == "UacAuth" && fact.Action == "SudoCommand";
        }

        private static UnixCommandMatches CollectUnixCommandMatches(List<Fact> facts)
        {
            var found = new UnixCommandMatches();
            var loaders = new List<KeyValuePair<Fact, string>>();
            var rootLoaders = new HashSet<Fact>();
            var ldd = new Dictionary<string, List<Fact>>(StringComparer.Ordinal);
            foreach (Fact fact in facts)
            {
                UnixCommandForm form;
                if (!TryGetUnixCommandForm(fact, out form)) continue;
                string command = FirstEntity(fact, "CommandLine"), directory = "", renamed = "";
                bool truncated, root = false;
                List<UnixCall> calls = ParseUnixCalls(command, form, out truncated);
                if (truncated || (form == UnixCommandForm.AuditArgv && GetSemicolonDetailValue(fact.Details, "arguments_incomplete", false, false) == "1")) found.Truncated++;
                int recorded = 0;
                UnixCall main = calls.Count > 0 ? calls[0] : new UnixCall();
                if (form == UnixCommandForm.AuditArgv)
                {
                    directory = GetSemicolonDetailValue(fact.Details, "cwd", false, true);
                    renamed = RenamedExecutable(fact, command, directory);
                    root = RunsAsRoot(fact, command, renamed);
                    if (renamed.Length > 0)
                    {
                        // The process chooses its own first argument; the kernel recorded which program really ran.
                        List<string> words = SplitUnixArguments(command.Length > MaxUnixCommandInspectChars ? command.Substring(0, MaxUnixCommandInspectChars) : command, form);
                        words[0] = renamed;
                        List<UnixCall> real = ParseUnixWords(words);
                        if (real.Count > 0) main = real[0];
                        calls.AddRange(real);
                        recorded = real.Count;
                    }
                }
                int claimed = renamed.Length > 0 ? calls.Count - recorded : 0;
                for (int i = 0; i < calls.Count; i++)
                {
                    UnixCall call = calls[i];
                    call.Directory = directory;
                    // Calls that come only from a first argument that the process chose itself prove nothing.
                    bool firm = root && i >= claimed;
                    MatchUnixCall(call, fact, firm, found);
                    string loaded = LoaderTarget(call);
                    if (loaded != null) { loaders.Add(new KeyValuePair<Fact, string>(fact, loaded)); if (firm) rootLoaders.Add(fact); }
                    if (form != UnixCommandForm.AuditArgv) continue;
                    foreach (string target in LddTargets(call))
                    {
                        string key = LddKey(fact, FirstEntity(fact, "ProcessId"), target);
                        List<Fact> users;
                        if (!ldd.TryGetValue(key, out users)) ldd[key] = users = new List<Fact>();
                        users.Add(fact);
                    }
                }
                if (form == UnixCommandForm.AuditArgv) AddSessionEvent(found.Session, fact, command, renamed, main);
            }
            var lddTimes = ldd.ToDictionary(p => p.Key, p => new UnixTimeIndex(p.Value), StringComparer.Ordinal);
            var usedLdd = new HashSet<string>(StringComparer.Ordinal);
            foreach (var loader in loaders.OrderBy(l => l.Key.Time))
                (StartedByLdd(loader.Key, loader.Value, lddTimes, usedLdd) ? found.LoaderLdd : found.Loader).Add(loader.Key, rootLoaders.Contains(loader.Key));
            return found;
        }

        // sudo, su and pkexec are logged with the effective user root before they have checked the caller, and they can start the
        // command as another user. The command itself has an audit record of its own.
        private static bool RunsAsRoot(Fact fact, string command, string renamed)
        {
            string euid = FirstEntity(fact, "EffectiveUserId");
            if ((euid.Length > 0 ? euid : FirstEntity(fact, "UserId")) != "0") return false;
            int space = command.IndexOf(' ');
            string started = ExtractBasename(renamed.Length > 0 ? renamed : space < 0 ? command : command.Substring(0, space));
            return started != "su" && started != "runuser" && started != "doas" && started != "pkexec" && !started.StartsWith("sudo", StringComparison.Ordinal);
        }

        private static string LddKey(Fact fact, string processId, string target)
        {
            return UnixSessionKey(fact) + "\n" + processId + "\n" + target;
        }

        // ldd starts the loader from a subshell, so the parent of the loader is ldd or a process that ldd started just before.
        // A loader that the same user starts next to ldd has the older login shell as its parent. The audit log does not record
        // the subshells, so near process numbers are only a hint: one ldd run explains one loader start, and the match stays as Low.
        private static bool StartedByLdd(Fact loader, string target, Dictionary<string, UnixTimeIndex> ldd, HashSet<string> used)
        {
            int parent;
            if (ldd.Count == 0 || !int.TryParse(FirstEntity(loader, "ParentProcessId"), NumberStyles.None, CultureInfo.InvariantCulture, out parent)) return false;
            for (int back = 0; back <= 20 && parent - back > 0; back++)
            {
                UnixTimeIndex times;
                string key = LddKey(loader, (parent - back).ToString(CultureInfo.InvariantCulture), target);
                if (ldd.TryGetValue(key, out times) && times.Near(loader, 0) && used.Add(key)) return true;
            }
            return false;
        }

        /// <summary>The executable from the audit record when the first argument names another program, otherwise an empty text.</summary>
        private static string RenamedExecutable(Fact fact, string command, string directory)
        {
            string executable = FirstEntity(fact, "Path");
            // Without an executable the first path is the working directory.
            if (executable.Length == 0 || executable == directory || command.Length == 0) return "";
            int space = command.IndexOf(' ');
            string started = ExtractBasename(space < 0 ? command : command.Substring(0, space)).TrimStart('-'), real = ExtractBasename(executable);
            if (real.Length == 0 || started == real || real == "busybox" || real == "toybox" || real == "coreutils" ||
                (IsUnixLoginShellName(started) && IsUnixLoginShellName(real))) return "";
            // vim and vim.basic, python3 and python3.12
            if (started.Length > 1 && real.StartsWith(started, StringComparison.Ordinal) && !char.IsLetter(real[started.Length])) return "";
            return executable;
        }

        private static void MatchUnixCall(UnixCall call, Fact fact, bool firm, UnixCommandMatches found)
        {
            if (ReadsShadow(call)) found.Shadow.Add(fact, firm);
            if (RunsReconTool(call)) found.Recon.Add(fact, firm);
            foreach (string target in UnixWriteTargets(call))
            {
                string path = NormalizeUnixPath(target, call.Directory);
                if (path == "/etc/ld.so.preload") found.Preload.Add(fact, firm);
                if (IsAuthorizedKeysPath(path)) found.SshKey.Add(fact, firm);
            }
            if (DeletesBackups(call)) found.BackupDelete.Add(fact, firm);
            if (PrunesBackups(call)) found.BackupPrune.Add(fact, firm);
            AddServiceStop(call, fact, firm, found);
            if (call.Program == "userdel" || call.Program == "deluser" || call.Program == "groupdel" || call.Program == "delgroup") found.AccountDelete.Add(fact, firm);
        }

        // ---- matching one call ----

        private static bool ReadsShadow(UnixCall call)
        {
            if (call.Reads.Any(p => IsShadowPath(call, p))) return true;
            if (!IsInArrayOrdinal(ContentReaders, call.Program)) return false;
            if (call.Program == "dd") return call.Args.Any(a => a.StartsWith("if=", StringComparison.Ordinal) && IsShadowPath(call, a.Substring(3)));
            if (call.Program == "tar" && call.Args.Count > 0 && call.Args[0].IndexOfAny(new[] { 'x', 't' }) >= 0 && call.Args[0].IndexOf('c') < 0 &&
                call.Args[0].TrimStart('-').All(char.IsLetter)) return false;
            var values = new List<KeyValuePair<string, string>>();
            List<string> operands = UnixFileOperands(call, values);
            // The last operand of a copy is its destination.
            if ((call.Program == "cp" || call.Program == "scp" || call.Program == "rsync") && operands.Count > 1 &&
                UnixOptionValue(values, "-t", "--target-directory", "--target") == null) operands.RemoveAt(operands.Count - 1);
            bool patterns = call.Program != "tar" && call.Program != "cut" && call.Program != "rsync";
            return operands.Any(p => IsShadowPath(call, p)) || (patterns && values.Any(v => (v.Key == "-f" || v.Key == "--file") && IsShadowPath(call, v.Value)));
        }

        private static bool IsShadowPath(UnixCall call, string path)
        {
            return IsInArrayOrdinal(ShadowPaths, NormalizeUnixPath(path, call.Directory));
        }

        private static bool RunsReconTool(UnixCall call)
        {
            if (IsReconToolName(call.Program)) return true;
            if (!UnixInterpreter(call.Program) && call.Program != "ash" && call.Program != "source" && call.Program != ".") return false;
            if (UnixInlineScript(call, false) != null) return false;
            var values = new List<KeyValuePair<string, string>>();
            string script = UnixOperands(call, values).FirstOrDefault(a => a.Length > 0 && a[0] != '+');
            if (!IsUnixLoginShellName(call.Program) && UnixOptionValue(values, "-c", "-e", "-E", "-m") != null) return false;
            return script != null && IsReconToolName(ExtractBasename(script));
        }

        private static bool IsReconToolName(string name)
        {
            string value = name.ToLowerInvariant();
            return value.StartsWith("linpeas", StringComparison.Ordinal) || value.StartsWith("linux-exploit-suggester", StringComparison.Ordinal) ||
                IsInArrayOrdinal(ReconScripts, value);
        }

        private static bool IsAuthorizedKeysPath(string path)
        {
            foreach (string name in new[] { ".ssh/authorized_keys", ".ssh/authorized_keys2" })
                if (path == name || path.EndsWith("/" + name, StringComparison.Ordinal)) return true;
            return false;
        }

        // ld.so, ld-linux-x86-64.so.2, ld64.so.2, ld-2.31.so and ld-musl-x86_64.so.1
        private static bool IsDynamicLoaderName(string name)
        {
            if (!name.StartsWith("ld", StringComparison.Ordinal)) return false;
            int suffix = name.IndexOf(".so", StringComparison.Ordinal);
            if (suffix < 0 || (suffix + 3 < name.Length && name[suffix + 3] != '.')) return false;
            string middle = name.Substring(2, suffix - 2);
            return middle.Length == 0 || middle == "64" || middle.StartsWith("-linux", StringComparison.Ordinal) || middle.StartsWith("-musl-", StringComparison.Ordinal) ||
                (middle.Length > 1 && middle[0] == '-' && char.IsDigit(middle[1]));
        }

        /// <summary>The program or library outside the system folders that a directly executed dynamic loader loads, or null.</summary>
        private static string LoaderTarget(UnixCall call)
        {
            if (!IsDynamicLoaderName(call.Program)) return null;
            string library = null;
            for (int i = 0; i < call.Args.Count; i++)
            {
                string arg = call.Args[i];
                if (arg == "--list" || arg == "--verify" || arg == "--help" || arg == "--version" || arg.StartsWith("--list-", StringComparison.Ordinal)) return null;
                if (IsInArrayOrdinal(LoaderValueOptions, arg))
                {
                    i++;
                    if (i < call.Args.Count && (arg == "--preload" || arg == "--library-path" || arg == "--audit"))
                        foreach (string item in call.Args[i].Split(':', ' '))
                            if (library == null && item.IndexOf('/') >= 0) library = OutsideSystem(call, item);
                    continue;
                }
                if (arg.StartsWith("--", StringComparison.Ordinal)) continue;
                return OutsideSystem(call, arg) ?? library;
            }
            return null;
        }

        private static string OutsideSystem(UnixCall call, string path)
        {
            string target = NormalizeUnixPath(path, call.Directory) + "/";
            // Software in /opt and /snap may bring its own loader. The loader of the system has no reason to start it.
            bool system = new[] { "/bin/", "/sbin/", "/usr/", "/lib/", "/lib64/", "/lib32/", "/libx32/" }.Any(p => target.StartsWith(p, StringComparison.Ordinal)) ||
                new[] { "/opt/", "/snap/" }.Any(p => target.StartsWith(p, StringComparison.Ordinal) && call.ProgramPath.StartsWith(p, StringComparison.Ordinal));
            return system ? null : target.TrimEnd('/');
        }

        private static IEnumerable<string> LddTargets(UnixCall call)
        {
            // ldd is a shell script, so audit records it as an argument of the shell.
            if (IsUnixShellName(call.Program) && call.Args.Count > 0 && (call.Args[0] == "/usr/bin/ldd" || call.Args[0] == "/bin/ldd"))
                return call.Args.Skip(1).Where(a => !a.StartsWith("-", StringComparison.Ordinal)).Select(p => NormalizeUnixPath(p, call.Directory));
            return Enumerable.Empty<string>();
        }

        private static bool IsBackupPath(UnixCall call, string path)
        {
            string value = NormalizeUnixPath(path, call.Directory);
            return BackupFolders.Any(f => value == f || value.StartsWith(f + "/", StringComparison.Ordinal));
        }

        private static bool DeletesBackups(UnixCall call)
        {
            if (call.Program == "rm")
            {
                bool recursive = HasUnixFlag(call, "rR", "--recursive");
                return UnixOperands(call).Any(p => IsBackupPath(call, p) && (recursive || p.IndexOf('*') >= 0));
            }
            if (call.Program == "shred") return UnixOperands(call).Any(p => IsBackupPath(call, p));
            return call.Program == "find" && FindDeletesBackups(call);
        }

        private static bool FindDeletesBackups(UnixCall call)
        {
            List<string> args = call.Args;
            int i = 0;
            while (i < args.Count && (args[i] == "-L" || args[i] == "-H" || args[i] == "-P" || args[i] == "-D" || args[i].StartsWith("-O", StringComparison.Ordinal)))
                i += args[i] == "-D" ? 2 : 1;
            bool folder = args.Skip(i).TakeWhile(a => a.Length == 0 || (a[0] != '-' && a[0] != '(' && a[0] != '!')).Any(p => IsBackupPath(call, p));
            if (!folder) return false;
            bool deletes = false;
            for (; i < args.Count; i++)
            {
                string arg = args[i];
                // Conditions on age or name are the usual way to rotate backups. A name of only wildcards is no condition.
                if (arg == "-mtime" || arg == "-ctime" || arg == "-atime" || arg == "-mmin" || arg == "-cmin" || arg == "-amin") return false;
                if ((arg == "-name" || arg == "-iname") && i + 1 < args.Count && args[i + 1].Trim('*').Length > 0) return false;
                if (arg == "-delete") deletes = true;
                if (arg == "-exec" || arg == "-execdir" || arg == "-ok" || arg == "-okdir")
                    deletes |= ParseUnixWords(args.Skip(i + 1).TakeWhile(a => a != ";" && a != "+").ToList())
                        .Any(c => c.Program == "rm" || c.Program == "shred" || c.Program == "unlink");
            }
            return deletes;
        }

        private static bool PrunesBackups(UnixCall call)
        {
            string name = call.Program;
            if (name != "lvremove" && name != "zfs" && name != "btrfs" && name != "restic" && name != "borg") return false;
            List<string> operands = UnixOperands(call);
            if (name == "lvremove") return operands.Any(o => o.IndexOf("snap", StringComparison.OrdinalIgnoreCase) >= 0);
            if (name == "zfs") return operands.Count > 0 && operands[0] == "destroy";
            if (name == "btrfs") return operands.Count > 1 && operands[0].StartsWith("sub", StringComparison.Ordinal) && operands[1].StartsWith("del", StringComparison.Ordinal);
            if (name == "restic") return operands.Contains("prune") || operands.Contains("forget");
            return operands.Contains("prune") || operands.Contains("delete");
        }

        private static void AddServiceStop(UnixCall call, Fact fact, bool firm, UnixCommandMatches found)
        {
            List<string> operands = UnixOperands(call);
            IEnumerable<string> names = null;
            if (call.Program == "systemctl" && operands.Count > 1)
            {
                string verb = operands[0];
                if (verb == "stop" || verb == "disable" || verb == "mask" || (verb == "kill" && !OnlyReopensLogs(call, operands.Skip(1)))) names = operands.Skip(1);
            }
            else if ((call.Program == "service" || call.Program == "rc-service") && operands.Count > 1 && operands[1] == "stop") names = operands.Take(1);
            else if (call.ProgramPath.StartsWith("/etc/init.d/", StringComparison.Ordinal) && operands.Contains("stop")) names = new[] { call.Program };
            else if ((call.Program == "pkill" || call.Program == "killall") && operands.Any(IsSecurityService) && !OnlyReopensLogs(call, operands)) found.SecurityStop.Add(fact, firm);
            else if (call.Program == "auditctl")
            {
                int enable = call.Args.IndexOf("-e");
                if (call.Args.Contains("-D") || call.Args.Contains("-e0") || (enable >= 0 && enable + 1 < call.Args.Count && call.Args[enable + 1] == "0")) found.SecurityStop.Add(fact, firm);
            }
            if (names != null) (names.Any(IsSecurityService) ? found.SecurityStop : found.OtherStop).Add(fact, firm);
        }

        // For pkill, -s selects a session and not a signal.
        private static bool OnlyReopensLogs(UnixCall call, IEnumerable<string> services)
        {
            var values = new List<KeyValuePair<string, string>>();
            UnixOperands(call, values);
            List<string> signals = values.Where(v => v.Key == "--signal" || (v.Key == "-s" && call.Program != "pkill"))
                .Select(v => v.Value.StartsWith("SIG", StringComparison.Ordinal) ? v.Value.Substring(3) : v.Value).ToList();
            // USR1 and USR2 end a process that does not expect them.
            bool logDaemons = services.Where(IsSecurityService).All(s => IsInArrayOrdinal(LogDaemons, SecurityServiceName(s)));
            return signals.Count > 0 && signals.All(s => IsInArrayOrdinal(ReopenSignals, s) || (logDaemons && IsInArrayOrdinal(LogDaemonSignals, s)));
        }

        private static string SecurityServiceName(string unit)
        {
            string name = ExtractBasename(unit);
            foreach (string suffix in new[] { ".service", ".socket" })
                if (name.EndsWith(suffix, StringComparison.Ordinal)) name = name.Substring(0, name.Length - suffix.Length);
            return name;
        }

        private static bool IsSecurityService(string unit)
        {
            string name = SecurityServiceName(unit);
            return IsInArrayOrdinal(SecurityServices, name) || name.StartsWith("ossec", StringComparison.Ordinal);
        }

        // ---- sudo followed by a root shell ----

        private static void AddSessionEvent(List<UnixSessionEvent> events, Fact fact, string command, string renamed, UnixCall call)
        {
            if (!FactTimeMetadata.HasUsableTime(fact.Time) || UnixTerminal(fact).Length == 0) return;
            int space = command.IndexOf(' ');
            string started = ExtractBasename(renamed.Length > 0 ? renamed : space < 0 ? command : command.Substring(0, space)), uid = FirstEntity(fact, "UserId");
            UnixSessionKind kind;
            if (started == "sudo" && (IsInArrayOrdinal(ShellEscapePrograms, call.Program) || call.Program.StartsWith("python", StringComparison.Ordinal)))
            {
                // The same sudo is recorded again after it changed to root; only the call by the user counts.
                if (uid.Length == 0 || uid == "0") return;
                kind = UnixSessionKind.EscapeProgram;
            }
            else if (started == "sudo" || started == "su" || started == "doas" || started == "pkexec")
            {
                // Root needs no permission, so a request by root does not explain how the user became root.
                if (uid == "0" || !RequestsRootShell(started, command, call)) return;
                kind = UnixSessionKind.RequestedShell;
            }
            else if (FirstEntity(fact, "EffectiveUserId") == "0" && IsInteractiveShellCall(call)) kind = UnixSessionKind.RootShell;
            else return;
            events.Add(new UnixSessionEvent { Fact = fact, Kind = kind });
        }

        private static bool RequestsRootShell(string started, string command, UnixCall call)
        {
            if (call.Args.Contains("--version") || call.Args.Contains("--help")) return false;
            if (started == "sudo" && !SudoTargetsRoot(command)) return false;
            if (IsUnixLoginShellName(call.Program)) return true;
            List<string> operands = UnixOperands(call).Where(o => o != "-").ToList();
            if (call.Program == "su") return UnixInlineScript(call, false) == null && (operands.Count == 0 || operands[0] == "root");
            if (call.Program == "pkexec") return operands.Count == 0 || IsUnixLoginShellName(ExtractBasename(operands[0]));
            if (call.Program.Length > 0) return false;
            // sudo -i, sudo -s or doas -s without a program. sudo -k, -l and -v start nothing.
            foreach (string word in command.Split(' ').Skip(1).Take(64))
            {
                if (word == "--login" || word == "--shell") return true;
                if (word.Length < 2 || word[0] != '-' || word[1] == '-') continue;
                foreach (char c in word.Substring(1))
                {
                    if (c == 's' || (c == 'i' && started == "sudo")) return true;
                    if ("ughpCTrtDRU".IndexOf(c) >= 0) break;
                }
            }
            return false;
        }

        private static bool SudoTargetsRoot(string command)
        {
            var sudo = new UnixCall { Program = "sudo" };
            List<string> words = SplitUnixArguments(command.Length > MaxUnixCommandInspectChars ? command.Substring(0, MaxUnixCommandInspectChars) : command, UnixCommandForm.AuditArgv);
            // Only the options before the program belong to sudo.
            for (int i = 1; i < words.Count && words[i].StartsWith("-", StringComparison.Ordinal) && words[i] != "--"; i++)
            {
                sudo.Args.Add(words[i]);
                if (i + 1 < words.Count && UnixWrapperTakesNext("sudo", words[i])) sudo.Args.Add(words[++i]);
            }
            var values = new List<KeyValuePair<string, string>>();
            UnixOperands(sudo, values);
            string user = UnixOptionValue(values, "-u", "--user");
            return user == null || user == "root" || user == "#0";
        }

        private static string UnixTerminal(Fact fact)
        {
            string terminal = FirstEntity(fact, "Terminal");
            return terminal == "(none)" || terminal == "?" ? "" : terminal;
        }

        // Newer sudo versions start the command on a terminal of its own, so the login session is enough when there is one.
        private static string UnixSessionKey(Fact fact)
        {
            string session = FirstEntity(fact, "SessionId");
            if (session.Length > 0 && session != "4294967295" && session != "-1" && session != "unset") return "session " + session;
            string terminal = UnixTerminal(fact);
            return terminal.Length > 0 ? "terminal " + terminal : "";
        }

        private static void AddUnixSudoEscapeRule(GuidedHuntResult result, List<UnixSessionEvent> events)
        {
            var match = new UnixCommandMatch();
            foreach (var session in events.GroupBy(e => UnixSessionKey(e.Fact), StringComparer.Ordinal))
            {
                // The nearest earlier sudo in the session explains the shell.
                UnixSessionEvent last = null;
                foreach (UnixSessionEvent item in session.OrderBy(e => e.Fact.Time))
                {
                    if (item.Kind != UnixSessionKind.RootShell) { last = item; continue; }
                    if (last == null || last.Kind != UnixSessionKind.EscapeProgram || (item.Fact.Time - last.Fact.Time).TotalMinutes > 10) continue;
                    match.Add(last.Fact);
                    match.Add(item.Fact);
                }
            }
            AddUnixCommandMatch(result, match, "GH-UNIX-PRIVESC-001", "Root shell after sudo of a program with a shell escape", "Medium",
                "Privilege Escalation", "T1548.003", "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
                "audit execution fact(s) show a non-root user running sudo for a program that can start a shell, and an interactive root shell in the same session within 10 minutes.",
                "The rule pairs the audit executions by session, or by terminal when there is no login session. The parent process chain is not proven. A sudo or su that asked for a root shell itself explains the shell and is not matched, even if the password was refused.",
                "Did the user start this root shell from inside the allowed program, and were they meant to have full root access?",
                "Pagers, editors and interpreters that run under sudo can start a root shell. Administrators also do this on purpose.", "privilege-escalation");
        }

        // ---- rules ----

        /// <summary>Adds a match with counts per source. Sudo rows that could not be read with certainty never carry a match above Low, and only firm facts carry High.</summary>
        private static GuidedHuntRuleMatch AddUnixCommandMatch(GuidedHuntResult result, UnixCommandMatch found, string id, string title, string severity,
            string tactic, string techniqueId, string techniqueName, string summary, string explanation, string question, string why, string tag)
        {
            if (found.Facts.Count == 0) return null;
            string limited = "";
            if (found.Facts.All(IsUncertainSudoFact)) severity = "Low";
            else if (severity == "High" && found.Firm.Count == 0)
            {
                severity = "Medium";
                limited = " The severity is limited to Medium: no audit record shows that root ran such a command.";
            }
            string hypothesis = id.Replace("GH-UNIX-", "GH-HYP-UNIX-");
            var match = CreateMatch(id, title, severity, tactic, techniqueId, techniqueName, hypothesis);
            match.Summary = found.Facts.Count.ToString(CultureInfo.InvariantCulture) + " " + summary + UnixCommandSources(found) + limited;
            match.Explanation = explanation + " One execution can appear in audit, sudo log and journal facts, so the count is not a number of executions. " +
                "Shell history shows typed text, not proof that the command ran. Audit facts show that the program started, not that it succeeded." +
                (found.Facts.Any(f => f.Source == "UacAuth") ? " The sudo log does not keep quotes, and local users can write false rows to text logs (for example with logger)." : "");
            PopulateEvidence(match, found.Ordered().Take(5).ToList(), 5);
            AddHypothesis(result, hypothesis, title, question, why, new[] { id }, new[] { "unix", "command", tag });
            result.RuleMatches.Add(match);
            return match;
        }

        private static string UnixCommandSources(UnixCommandMatch found)
        {
            var labels = new[] {
                new KeyValuePair<string, string>("UacAudit", "audit"), new KeyValuePair<string, string>("UacShellHistory", "shell history"),
                new KeyValuePair<string, string>("UacAuth", "sudo log"), new KeyValuePair<string, string>("UacJournalEvent", "journal"),
                new KeyValuePair<string, string>("UacPersistence", "configuration") };
            string[] parts = labels.Select(l => new { l.Value, Count = found.Facts.Count(f => f.Source == l.Key) })
                .Where(l => l.Count > 0).Select(l => l.Value + " " + l.Count.ToString(CultureInfo.InvariantCulture)).ToArray();
            string[] users = found.Facts.Where(f => f.Source == "UacAudit").Select(f => FirstEntity(f, "UserId")).Where(u => u.Length > 0).GroupBy(u => u, StringComparer.Ordinal)
                .OrderBy(g => g.Key == "0" ? 0 : 1).ThenByDescending(g => g.Count()).ThenBy(g => g.Key, StringComparer.Ordinal).Take(3)
                .Select(g => LimitUnixLabel(QuoteUnixEvidence(g.Key)).Trim('"') + " (" + g.Count().ToString(CultureInfo.InvariantCulture) + ")").ToArray();
            List<string> examples = found.Examples();
            return (parts.Length > 0 ? " Sources: " + string.Join(", ", parts) + "." : "") +
                (users.Length > 0 ? " Audit user ids: " + string.Join(", ", users) + "." : "") +
                (examples.Count > 0 ? " Examples: " + string.Join(", ", examples.ToArray()) + "." : "");
        }

        private static bool IsUncertainSudoFact(Fact fact)
        {
            if (fact.Source != "UacAuth") return false;
            string details = fact.Details ?? "";
            UacAuthTrustInfo trust = ParseUacAuthDetails(details);
            // The journal names the sender of a message. A row from another program than sudo is not a sudo record.
            return (trust.HasOrigin && trust.Origin != "verified") || (details.IndexOf("fields_ambiguous=1", StringComparison.Ordinal) >= 0 ||
                details.IndexOf("continuation_unchecked=1", StringComparison.Ordinal) >= 0);
        }

        private static void AddUnixShadowReadRule(GuidedHuntResult result, UnixCommandMatch found)
        {
            AddUnixCommandMatch(result, found, "GH-UNIX-CRED-001", "Command read or copied the Unix password hash file", "Medium",
                "Credential Access", "T1003.008", "OS Credential Dumping: /etc/passwd and /etc/shadow",
                "command fact(s) pass /etc/shadow, /etc/gshadow or their backup copies to a program that reads content.",
                "The rule looks at the program and its arguments, so commands that only check the file, such as stat and ls, do not match. The read may have failed for lack of rights.",
                "Who read the password hashes, and was it a backup, a hardening check or credential theft?",
                "Password hashes can be cracked offline. Backup scripts and compliance scanners also read these files.", "credential-access");
        }

        private static void AddUnixReconToolRule(GuidedHuntResult result, UnixCommandMatch found)
        {
            AddUnixCommandMatch(result, found, "GH-UNIX-RECON-001", "Unix privilege escalation enumeration tool executed", "Medium",
                "Discovery", "T1082", "System Information Discovery",
                "command fact(s) start a program or script with the name of a known enumeration tool, such as linpeas, LinEnum, linux-exploit-suggester or pspy.",
                "Only the started program or the script of an interpreter counts, not a name in other arguments. A renamed tool is not found.",
                "Was this an approved security test, or did an intruder look for a way to gain root?",
                "These tools list weak settings for privilege escalation. Security teams use the same tools.", "discovery");
        }

        private static void AddUnixPreloadWriteRule(GuidedHuntResult result, UnixCommandMatch found)
        {
            // The same rule as the configuration entry: the file content and the write support each other.
            AddUnixCommandMatch(result, found, "GH-UNIX-PRELOAD-001", "Command wrote /etc/ld.so.preload", "High",
                "Persistence / Defense Evasion", "T1574.006", "Hijack Execution Flow: Dynamic Linker Hijacking",
                "command fact(s) write /etc/ld.so.preload by redirection, tee, dd, sed -i, cp, mv, install, ln, wget or curl.",
                "Commands that read or remove the file do not match. The write may have failed, and the file may be gone at collection time.",
                "Which library was written to /etc/ld.so.preload, and is it part of approved software?",
                "A library in this file is loaded into nearly every process. Only few monitoring products use it.", "ld-preload");
        }

        private static void AddUnixSshKeyWriteRule(GuidedHuntResult result, UnixCommandMatch found)
        {
            AddUnixCommandMatch(result, found, "GH-UNIX-SSHKEY-002", "Command wrote an SSH authorized_keys file", "Medium",
                "Persistence", "T1098.004", "Account Manipulation: SSH Authorized Keys",
                "command fact(s) write a .ssh/authorized_keys file by redirection, tee, dd, sed -i, cp, mv, install, ln, wget or curl.",
                "ssh-copy-id, cloud-init and configuration tools write the same file in the same way.",
                "Whose key was added, for which account, and was it approved?",
                "An added key gives lasting access without a password.", "ssh");
        }

        private static void AddUnixBackgroundUnitRule(GuidedHuntResult result, List<Fact> facts, HashSet<Fact> persistMatched)
        {
            var found = new UnixCommandMatch();
            foreach (Fact fact in facts)
                if (fact != null && fact.Source == "UacPersistence" && !persistMatched.Contains(fact) &&
                    GetPersistenceMechanism(fact).StartsWith("systemd-", StringComparison.Ordinal) &&
                    ParseUnixCalls(FirstEntity(fact, "CommandLine"), UnixCommandForm.UnitExec).Any(c => c.Depth > 0 && c.Background && c.Program.Length > 0)) found.Add(fact);
            if (found.Facts.Count == 0) return;
            const string id = "GH-UNIX-PERSIST-004", title = "Systemd unit starts a background program through a shell";
            var match = CreateMatch(id, title, "Medium", "Persistence", "T1543.002", "Create or Modify System Process: Systemd Service", "GH-HYP-UNIX-PERSIST-004");
            match.Summary = found.Facts.Count.ToString(CultureInfo.InvariantCulture) +
                " systemd Exec line(s) run a shell script text that puts a program in the background, so systemd does not show that program as the service." + UnixCommandSources(found);
            match.Explanation = "The rule matches a single & in the script of sh -c, outside quotes and redirections. Units already matched by GH-UNIX-PERSIST-001 are left out. The unit file does not prove that the program ran.";
            PopulateEvidence(match, found.Facts, 5);
            AddHypothesis(result, "GH-HYP-UNIX-PERSIST-004", title, "Is the background program part of the installed package, or was it added to the unit later?",
                "Intruders add a second program to a trusted service in this way. Some vendor units also use it.", new[] { id }, new[] { "unix", "systemd", "persistence" });
            result.RuleMatches.Add(match);
        }

        private static void AddUnixLoaderRule(GuidedHuntResult result, UnixCommandMatches found)
        {
            bool onlyLdd = found.Loader.Facts.Count == 0;
            AddUnixCommandMatch(result, onlyLdd ? found.LoaderLdd : found.Loader, "GH-UNIX-EXEC-001", "Dynamic loader executed a program outside the system folders",
                onlyLdd ? "Low" : "Medium", "Defense Evasion", "T1218", "System Binary Proxy Execution",
                "command fact(s) start a program through the dynamic loader (ld-linux, ld-musl, ld.so) instead of directly, or make it load a library from another folder." +
                    (onlyLdd ? " The process numbers suggest that ldd started the loader for this file." : ""),
                "The path of the program or library is outside /bin, /sbin, /usr and /lib*, or is relative. Software in /opt and /snap that uses a loader of its own does not match. The loader options --list and --verify do not match.",
                "Why was this program not started directly, and what does it do?",
                "The loader can start a file without execute permission and hides its name from simple process checks. Developers and ldd also use it.", "defense-evasion");
        }

        private static void AddUnixBackupDeletionRule(GuidedHuntResult result, UnixCommandMatches found)
        {
            bool folders = found.BackupDelete.Facts.Count > 0;
            UnixCommandMatch deletion = folders ? found.BackupDelete : found.BackupPrune;
            if (deletion.Facts.Count == 0) return;
            bool loader = NearAudit(found.BackupDelete, found.Loader), stopped = NearAudit(found.BackupDelete, found.SecurityStop);
            string context = (loader ? " Root or the same session started a program through the dynamic loader within 60 minutes (GH-UNIX-EXEC-001)." : "") +
                (stopped ? " Root or the same session requested the stop of a security service within 60 minutes (GH-UNIX-IMPACT-002)." : "");
            var services = new UnixCommandMatch();
            var deletionTimes = new UnixTimeIndex(deletion.Facts);
            foreach (Fact stop in found.OtherStop.Facts)
                if (services.Facts.Count < 200 && deletionTimes.Near(stop, 60)) services.Add(stop);
            if (services.Facts.Count > 0) context += " The stop of other services was requested within 60 minutes, for example " + string.Join(", ", services.Examples().ToArray()) + ".";
            var match = AddUnixCommandMatch(result, deletion, "GH-UNIX-IMPACT-001", "Command deleted backups or snapshots", loader || stopped ? "High" : folders ? "Medium" : "Low",
                "Impact", "T1490", "Inhibit System Recovery",
                folders ? "command fact(s) delete a backup folder with rm -r, a wildcard, shred or find." : "command fact(s) remove snapshots or prune a backup repository.",
                "Deleting single files in /var/backups and find with an age or name filter do not match, because scheduled jobs rotate backups in this way. Snapshot removal and pruning alone are Low.",
                "Was this backup rotation or cleanup by an administrator, or preparation for data destruction or ransomware?",
                "Ransomware operators delete backups before or after encryption.", "impact");
            match.Summary += context;
        }

        // Only root and the session that deleted the backups count, so that another user cannot raise the severity.
        private static bool NearAudit(UnixCommandMatch deletions, UnixCommandMatch others)
        {
            List<Fact> audited = others.Facts.Where(f => f.Source == "UacAudit").ToList();
            var root = new UnixTimeIndex(others.Firm);
            var sessions = audited.Where(f => UnixSessionKey(f).Length > 0).GroupBy(UnixSessionKey, StringComparer.Ordinal)
                .ToDictionary(g => g.Key, g => new UnixTimeIndex(g), StringComparer.Ordinal);
            foreach (Fact deletion in deletions.Firm)
            {
                if (deletion.Source != "UacAudit") continue;
                UnixTimeIndex session;
                if (root.Near(deletion, 60) || (sessions.TryGetValue(UnixSessionKey(deletion), out session) && session.Near(deletion, 60))) return true;
            }
            return false;
        }

        private static void AddUnixSecurityStopRule(GuidedHuntResult result, UnixCommandMatch found)
        {
            AddUnixCommandMatch(result, found, "GH-UNIX-IMPACT-002", "Command to stop a logging or security service", "Medium",
                "Defense Evasion", "T1562.001", "Impair Defenses: Disable or Modify Tools",
                "command fact(s) request to stop, disable, mask or kill a logging or security service, or switch off or clear the audit rules.",
                "Signals that only reopen log files do not match, and neither do plain service stop messages in logs, because every shutdown writes them.",
                "Who stopped the service, was it started again, and which evidence is missing for that time?",
                "Intruders stop logging and protection first. Updates and maintenance stop the same services.", "defense-evasion");
        }

        private static void AddUnixAccountDeletionRule(GuidedHuntResult result, List<Fact> facts, UnixCommandMatch commands)
        {
            var found = new UnixCommandMatch();
            int unverified = 0;
            foreach (Fact fact in facts)
            {
                if (fact == null) continue;
                if (fact.Source == "UacAudit" && (fact.Action == "AccountDeleted" || fact.Action == "GroupDeleted")) found.Add(fact);
                else if (fact.Source == "UacJournalEvent" && fact.Action == "JournalAccountChange")
                {
                    string identifier = GetSemicolonDetailValue(fact.Details, "identifier", false, true);
                    if (identifier != "userdel" && identifier != "groupdel") continue;
                    if (!IsVerifiedAccountChange(fact)) unverified++;
                    found.Add(fact);
                }
            }
            foreach (Fact fact in commands.Facts) found.Add(fact);
            AddUnixCommandMatch(result, found, "GH-UNIX-ACCT-004", "Unix account or group deleted", "Low",
                "Impact", "T1531", "Account Access Removal",
                "fact(s) record or request the deletion of a local account or group." +
                    (unverified > 0 ? " For " + unverified.ToString(CultureInfo.InvariantCulture) + " journal fact(s) the trusted origin was not established." : ""),
                "The rule uses audit account records, journal messages of userdel and groupdel, and the commands userdel, deluser, groupdel and delgroup.",
                "Which account was deleted, by whom, and was it used before in this incident?",
                "Intruders delete accounts to remove traces or to lock out users. Package removal and normal administration also delete accounts.", "account");
        }
    }
}
