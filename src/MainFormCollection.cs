using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Text;
using System.Windows.Forms;
using IR_Collect.Utils;

namespace IR_Collect
{
    partial class MainForm
    {
        private volatile bool _collectionInProgress;
        private static readonly System.Threading.SemaphoreSlim _autoBuildFactStoreSemaphore = new System.Threading.SemaphoreSlim(1, 1);
        internal static bool ShouldAutoBuildFactStore(string autoBuildConfigValue, IR_Collect.Analysis.CaseData c)
        {
            return autoBuildConfigValue == "1" &&
                (c == null ||
                 c.FactStore == null ||
                 c.FactStore.Count == 0 ||
                 string.Equals(c.FactStoreFreshnessStatus, "stale", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(c.FactStoreFreshnessStatus, "load_failed", StringComparison.OrdinalIgnoreCase));
        }
        internal static string BuildCollectionCompletionMessage(bool caseLoaded, bool loadAttempted, IR_Collect.Collector.CollectionResult collectionResult)
        {
            string message = BuildCollectionCompletionMessageCore(caseLoaded, loadAttempted, collectionResult);
            // The console is hidden in GUI mode, so an unprotected or replaceable output is repeated here.
            if (collectionResult != null && collectionResult.CoverageReport != null &&
                !string.IsNullOrEmpty(collectionResult.CoverageReport.OutputAccessWarning))
                message += "\n\nOutput permissions: " + collectionResult.CoverageReport.OutputAccessWarning;
            if (collectionResult != null && !string.IsNullOrEmpty(collectionResult.HashFileWarning))
                message += "\n\nHash file: " + collectionResult.HashFileWarning;
            if (collectionResult != null && !string.IsNullOrEmpty(collectionResult.WorkingCopyWarning))
                message += "\n\nWorking copies: " + collectionResult.WorkingCopyWarning;
            if (collectionResult != null && !string.IsNullOrEmpty(collectionResult.PackagingWarning))
                message += "\n\nPackaging: " + collectionResult.PackagingWarning;
            return message;
        }

        private static string BuildCollectionCompletionMessageCore(bool caseLoaded, bool loadAttempted, IR_Collect.Collector.CollectionResult collectionResult)
        {
            bool hasErrors = collectionResult != null && collectionResult.HasErrors;
            bool hasCoverageGaps = collectionResult != null && collectionResult.HasCoverageGaps;
            if (hasErrors)
            {
                string collectionMessage = "Collection completed with errors.";
                string failedSummary = collectionResult.BuildFailureSummary();
                if (!string.IsNullOrEmpty(failedSummary))
                    collectionMessage += "\n\nFailed steps: " + failedSummary;
                if (caseLoaded)
                    collectionMessage += "\n\nCase loaded into platform with partial results.";
                else if (loadAttempted)
                    collectionMessage += "\n\nThe ZIP was created, but the case did not load into the platform.";
                return collectionMessage;
            }
            if (hasCoverageGaps)
            {
                string collectionMessage = "Collection completed with coverage gaps.";
                if (collectionResult != null && collectionResult.CoverageReport != null)
                {
                    var report = collectionResult.CoverageReport;
                    collectionMessage += string.Format(
                        "\n\nCoverage: {0} (complete {1}, partial {2}, failed {3}, skipped {4}, missing {5}).",
                        string.IsNullOrWhiteSpace(report.OverallStatus) ? "unknown" : report.OverallStatus,
                        report.CompletedSteps,
                        report.PartialSteps,
                        report.FailedSteps,
                        report.SkippedSteps,
                        report.MissingSteps);
                    if (report.SkippedByProfile != null && report.SkippedByProfile.Count > 0)
                        collectionMessage += "\n\nSkipped by profile: " + string.Join(", ", report.SkippedByProfile.ToArray()) + ".";
                }
                if (caseLoaded)
                    collectionMessage += "\n\nCase loaded into platform with partial results.";
                else if (loadAttempted)
                    collectionMessage += "\n\nThe ZIP was created, but the case did not load into the platform.";
                return collectionMessage;
            }
            if (collectionResult != null && !string.IsNullOrEmpty(collectionResult.PackagingWarning))
            {
                if (caseLoaded) return "Collection completed with packaging warnings. Case loaded into platform.";
                if (loadAttempted) return "Collection completed with packaging warnings, but the case did not load into the platform.";
                return "Collection completed with packaging warnings.";
            }
            if (caseLoaded) return "Collection Complete! Case loaded into platform.";
            if (loadAttempted) return "Collection complete, but the case did not load into the platform.";
            return "Collection Complete.";
        }

        /// <summary>Invoke on UI thread; no-op if form is disposed (avoids ObjectDisposedException from background threads).</summary>
        private void SafeInvoke(MethodInvoker action)
        {
            if (action == null) return;
            try
            {
                if (IsDisposed || !IsHandleCreated) return;
                if (InvokeRequired)
                    Invoke(action);
                else
                    action();
            }
            catch (ObjectDisposedException) { }
            catch (InvalidOperationException) { }
        }

        // Warns before collection when other accounts could replace a folder above the output; the operator may cancel.
        private bool ConfirmCollectionOutputLocation(string collectionOutputName)
        {
            string warning;
            try { warning = IR_Collect.Collector.CheckCollectionOutputLocation(collectionOutputName); }
            catch (Exception ex)
            {
                Logger.Warning("Output location check: " + ex.Message);
                return MessageBox.Show(
                    "Could not check the permissions of the folders that will hold the collection output.\n\n" +
                    "Start collection here anyway?",
                    "Collection output location", MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                    MessageBoxDefaultButton.Button2) == DialogResult.Yes;
            }
            if (string.IsNullOrEmpty(warning)) return true;
            return MessageBox.Show(
                "Output permissions warning:\n\n" + warning + "\n\n" +
                "The collection would be reported as output_access_protection=replaceable_parent.\n\n" +
                "Start collection here anyway?",
                "Collection output location", MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2) == DialogResult.Yes;
        }

        private void BtnCollect_Click(object sender, EventArgs e)
        {
            if (!IsAdmin())
            {
                var resp = MessageBox.Show("Need Admin rights for full collection (MFT). Elevate?", "Admin?", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                if (resp == DialogResult.Yes) { TryRunElevated(); return; }
            }

            string evidenceId = PromptEvidenceId();
            if (evidenceId == "__CANCEL__") return;

            string profile = CollectionModeProfileHelper.GetActive(config);
            string collectionOutputName = IR_Collect.Collector.GetCollectionOutputDirectoryName(evidenceId);
            CollectionRunContext runContext = CollectionImpactPolicy.Create(config, collectionOutputName, false);
            if (!ConfirmCollectionOutputLocation(collectionOutputName)) return;
            if (CollectionModeProfileHelper.IsTriageFast(profile))
            {
                MessageBox.Show(
                    "TriageFast profile is selected.\n\n" +
                    "- This mode is mainly a workflow label: Local Collect still uses the same collector scope as Standard unless you change other settings.\n" +
                    "- Live response can still perturb the host; this is not a footprint or tamper guarantee.\n\n" +
                    "Select OK to continue Local Collect.",
                    "Collection profile — TriageFast",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information);
            }
            if (CollectionModeProfileHelper.IsForensicStrict(profile))
            {
                var msg = new StringBuilder();
                msg.Append(
                    "ForensicStrict profile - read before continuing:\n\n" +
                    "- Live-response collection can change the system (timestamps, caches, defensive memory use). This is not zero-footprint and not a complete low-impact forensic suite.\n\n" +
                    "- Output workspace before ZIP:\n" + runContext.OutputTargetPath + "\n" +
                    "- Output target class: " + runContext.OutputTargetClass + "\n\n");
                if (CollectionImpactPolicy.ShouldWarnOnSystemDisk(config, runContext))
                    msg.Append("HIGH IMPACT WARNING: output is on the Windows system disk and will write to the examined host.\n\n");
                if (CollectionImpactPolicy.RequiresNonRemovableAcknowledgment(config, runContext))
                    msg.Append("The output target is not confirmed as removable media. Prefer an isolated evidence volume when practical.\n\n");
                if (runContext.RestrictedSteps.Count > 0)
                    msg.Append("Restricted by this profile:\n- " + string.Join("\n- ", runContext.RestrictedSteps.ToArray()) + "\n\n");
                msg.Append(
                    "- After collection, outbound ZIP upload is blocked while this profile remains selected.\n" +
                    "- In-app AI Analyze is blocked while this profile remains selected.\n\n" +
                    "Continue Local Collect?");
                if (MessageBox.Show(msg.ToString(), "ForensicStrict - live response", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                    return;

                if (CollectionImpactPolicy.RequiresSecondConfirmation(config, runContext))
                {
                    string second =
                        "Second confirmation required.\n\n" +
                        "I understand that this is live response, that the output target is " + runContext.OutputTargetClass +
                        ", and that profile-restricted steps can reduce collection coverage.\n\n" +
                        "Start collection now?";
                    if (MessageBox.Show(second, "ForensicStrict - confirm collection", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                        return;
                }
                runContext.OperatorAcknowledgedRisks = true;
            }

            lblCollectStatus.Text = "Collecting... Please wait.";
            progressCollect.Style = ProgressBarStyle.Marquee;
            progressCollect.MarqueeAnimationSpeed = 30;
            collectProgressPanel.Visible = true;
            btnCollect.Enabled = false;
            btnImport.Enabled = false;
            _collectionInProgress = true;
            Application.DoEvents();

            Action<string> onProgress = (msg) => SafeInvoke((MethodInvoker)(() => { if (lblCollectStatus != null && !lblCollectStatus.IsDisposed) lblCollectStatus.Text = msg; }));
            Action action = () => {
                try {
                    var collectionResult = IR_Collect.Collector.RunCollectionDetailed(evidenceId, onProgress, runContext);
                    string zipPath = collectionResult != null ? collectionResult.ZipPath : null;
                    string fullPath = null;
                    if (!string.IsNullOrEmpty(zipPath))
                    {
                        try { fullPath = Path.GetFullPath(zipPath); }
                        catch
                        {
                            fullPath = Path.IsPathRooted(zipPath) ? zipPath : Path.Combine(Environment.CurrentDirectory ?? "", zipPath);
                        }
                    }
                    string uploadTitle;
                    string localCollectRunProfileRaw = null;
                    if (collectionResult != null && collectionResult.CoverageReport != null)
                        localCollectRunProfileRaw = collectionResult.CoverageReport.CollectionModeProfile ?? "";
                    string uploadResult = TryUploadLocalCase(fullPath ?? zipPath, out uploadTitle, localCollectRunProfileRaw);
                    bool caseLoaded = false;
                    bool loadAttempted = !string.IsNullOrEmpty(fullPath) && File.Exists(fullPath);
                    var collectCompleteCfg = new ConfigManager();
                    bool showCompleteMsg = collectCompleteCfg.Get("ShowCollectionCompleteMessage") != "0";
                    SafeInvoke((MethodInvoker)delegate {
                        collectProgressPanel.Visible = false;
                        progressCollect.Style = ProgressBarStyle.Blocks;
                        btnCollect.Enabled = true;
                        btnImport.Enabled = true;
                        if (loadAttempted)
                            caseLoaded = LoadCase(fullPath);
                        string collectionMessage = BuildCollectionCompletionMessage(caseLoaded, loadAttempted, collectionResult);
                        MessageBoxIcon completionIcon = MessageBoxIcon.Information;
                        if (collectionResult != null && (collectionResult.HasErrors || collectionResult.HasCoverageGaps ||
                            !string.IsNullOrEmpty(collectionResult.PackagingWarning)))
                        {
                            completionIcon = MessageBoxIcon.Warning;
                        }
                        else if (loadAttempted && !caseLoaded)
                        {
                            completionIcon = MessageBoxIcon.Warning;
                        }
                        if (showCompleteMsg)
                        {
                            if (!string.IsNullOrEmpty(uploadResult)) ShowTextDialog(uploadTitle, uploadResult);
                            if (!string.IsNullOrEmpty(uploadResult))
                            {
                                collectionMessage += "\n\nUpload: review the separate upload response dialog.";
                                if (!string.IsNullOrEmpty(uploadTitle) && uploadTitle.IndexOf("Error", StringComparison.OrdinalIgnoreCase) >= 0)
                                    completionIcon = MessageBoxIcon.Warning;
                            }
                            MessageBox.Show(collectionMessage, (collectionResult != null && (collectionResult.HasErrors || collectionResult.HasCoverageGaps)) || (loadAttempted && !caseLoaded) || (!string.IsNullOrEmpty(uploadTitle) && uploadTitle.IndexOf("Error", StringComparison.OrdinalIgnoreCase) >= 0) ? "Collection Warning" : "Collection Complete", MessageBoxButtons.OK, completionIcon);
                        }
                        else if (lblCollectStatus != null && !lblCollectStatus.IsDisposed)
                        {
                            lblCollectStatus.Text = collectionResult != null && collectionResult.HasErrors
                                ? "Collection completed with errors."
                                : (collectionResult != null && collectionResult.HasCoverageGaps
                                    ? "Collection completed with coverage gaps."
                                    : (caseLoaded ? "Collection complete. Case loaded." : (loadAttempted ? "Collection complete, but case load failed." : "Collection complete.")));
                            collectProgressPanel.Visible = true;
                            var t = new Timer { Interval = 2000 };
                            t.Tick += (__, ___) => { t.Stop(); t.Dispose(); collectProgressPanel.Visible = false; };
                            t.Start();
                        }
                        if (!showCompleteMsg && !string.IsNullOrEmpty(uploadResult)) ShowTextDialog(uploadTitle, uploadResult);
                    });
                } catch (Exception ex) {
                    SafeInvoke((MethodInvoker)delegate {
                        collectProgressPanel.Visible = false;
                        progressCollect.Style = ProgressBarStyle.Blocks;
                        btnCollect.Enabled = true;
                        btnImport.Enabled = true;
                        MessageBox.Show("Error: " + ex.Message);
                    });
                }
                finally
                {
                    _collectionInProgress = false;
                }
            };
            action.BeginInvoke(null, null);
        }

        private void BtnImport_Click(object sender, EventArgs e)
        {
            OpenFileDialog dlg = new OpenFileDialog();
            dlg.Filter = "Evidence Archives|*.zip;*.tar;*.tar.gz;*.tgz|ZIP Archives|*.zip|UAC TAR Archives|*.tar;*.tar.gz;*.tgz|All Files|*.*";
            dlg.Multiselect = true;
            if (dlg.ShowDialog() == DialogResult.OK)
            {
                foreach(var f in dlg.FileNames) LoadCase(f);
            }
        }

        private void BtnImportFolder_Click(object sender, EventArgs e)
        {
            using (var dlg = new FolderBrowserDialog())
            {
                dlg.Description = "Select a folder of already-collected artifacts (triage output / unzipped case).";
                if (dlg.ShowDialog() == DialogResult.OK && !string.IsNullOrEmpty(dlg.SelectedPath))
                    LoadCaseFolder(dlg.SelectedPath);
            }
        }

        private void MainForm_DragDrop(object sender, DragEventArgs e)
        {
            if (e == null || e.Data == null || !e.Data.GetDataPresent(DataFormats.FileDrop)) return;
            try
            {
                string[] files = e.Data.GetData(DataFormats.FileDrop) as string[];
                if (files == null) return;
                foreach (string file in files)
                {
                    if (string.IsNullOrEmpty(file)) continue;
                    string normalized;
                    try { normalized = System.IO.Path.GetFullPath(file); } catch { continue; }
                    if (normalized.IndexOf("..", StringComparison.Ordinal) >= 0) { IR_Collect.Utils.Logger.Warning("DragDrop: path contains '..' rejected: " + file); continue; }
                    if (Directory.Exists(normalized))
                        LoadCaseFolder(normalized);
                    else if (IR_Collect.Analysis.ArchiveIntake.IsSupportedArchive(normalized))
                        LoadCase(normalized);
                }
            }
            catch (Exception ex) { Logger.Warning("DragDrop: " + ex.Message); }
        }

        private bool LoadCase(string path)
        {
            try {
                Cursor.Current = Cursors.WaitCursor;
                var c = IR_Collect.Analysis.CaseManager.LoadCase(path);
                return RegisterLoadedCase(c);
            }
            catch (Exception ex) { MessageBox.Show("Load Failed: " + ex.Message); Cursor.Current = Cursors.Default; }
            return false;
        }

        // Load a folder of already-collected artifacts (Phase 3.1 LoadCaseFromFolder) into the host tree,
        // exactly like a ZIP case. Surfaces the analysis-layer front door in the GUI.
        private bool LoadCaseFolder(string folder)
        {
            try
            {
                Cursor.Current = Cursors.WaitCursor;
                var c = IR_Collect.Analysis.CaseManager.LoadCaseFromFolder(folder);
                return RegisterLoadedCase(c);
            }
            catch (Exception ex) { MessageBox.Show("Folder Load Failed: " + ex.Message); Cursor.Current = Cursors.Default; }
            return false;
        }

        // Shared post-load wiring used by both ZIP (LoadCase) and folder (LoadCaseFolder) intake:
        // add the host node, surface load warnings, and kick off the background Fact Store build.
        private bool RegisterLoadedCase(IR_Collect.Analysis.CaseData c)
        {
            try
            {
                TreeNode node = new TreeNode(c.Hostname);
                node.Tag = c;
                treeHosts.Nodes.Add(node);

                UpdateSummary();
                Cursor.Current = Cursors.Default;

                if (c.LoadWarnings != null && c.LoadWarnings.Count > 0)
                {
                    var warningText = new StringBuilder();
                    warningText.AppendLine("Case loaded with warnings:");
                    warningText.AppendLine();
                    foreach (string warning in c.LoadWarnings)
                        warningText.AppendLine("- " + warning);
                    MessageBox.Show(warningText.ToString().TrimEnd(), "Load Warnings", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }

                if (ShouldAutoBuildFactStore(config.Get("FactStoreAutoBuild"), c))
                {
                    c.FactStoreBuilding = true;
                    var worker = new System.ComponentModel.BackgroundWorker();
                    worker.DoWork += (_, __) =>
                    {
                        try
                        {
                            _autoBuildFactStoreSemaphore.Wait();
                            var build = IR_Collect.Analysis.Correlation.FactStoreBuildCoordinator.BuildConfigured(c);
                            var store = build.Store;
                            __.Result = new object[] { c, store };
                        }
                        catch (Exception ex) { Logger.Warning("Auto Build Fact Store: " + ex.Message); __.Result = null; }
                        finally
                        {
                            try { _autoBuildFactStoreSemaphore.Release(); } catch { }
                        }
                    };
                    worker.RunWorkerCompleted += (_, ev) =>
                    {
                        if (ev.Error != null)
                        {
                            c.FactStoreBuilding = false;
                            Logger.Warning("Auto Build Fact Store: " + ev.Error.Message);
                            MessageBox.Show("Fact Store auto-build failed: " + ev.Error.Message, "Fact Store Warning", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                            return;
                        }
                        var pair = ev.Result as object[];
                        if (pair == null || pair.Length < 2)
                        {
                            c.FactStoreBuilding = false;
                            MessageBox.Show("Fact Store auto-build failed. The case loaded, but Fact Store data was not built.", "Fact Store Warning", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                            return;
                        }
                        var caseData = pair[0] as IR_Collect.Analysis.CaseData;
                        var store = pair[1] as IR_Collect.Analysis.Correlation.FactStore;
                        if (caseData == null || store == null)
                        {
                            c.FactStoreBuilding = false;
                            MessageBox.Show("Fact Store auto-build finished without usable results (internal error). The case is loaded; rebuild Fact Store from the Analysis menu if needed.", "Fact Store Warning", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                            return;
                        }
                        if (!IR_Collect.Analysis.CaseManager.LoadedCases.Any(x => object.ReferenceEquals(x, caseData)))
                        {
                            c.FactStoreBuilding = false;
                            return;
                        }
                        caseData.FactStore = store;
                        caseData.FactStoreBuilding = false;
                        if (config.Get("FactStoreWriteSqlite") == "1" && store.Count > 0)
                        {
                            try
                            {
                                string dbPath = IR_Collect.Analysis.CaseManager.GetAnalysisOutputPath(caseData, ArtifactNames.FactStoreDb);
                                if (!string.IsNullOrEmpty(dbPath))
                                    IR_Collect.Analysis.Correlation.FactStorePersistence.SaveToSqlite(store, dbPath);
                                IR_Collect.Analysis.CaseManager.RefreshAnalysisWorkspaceManifest(caseData);
                            }
                            catch (Exception ex) { Logger.Warning("FactStore SQLite save: " + ex.Message); }
                        }
                        IR_Collect.Analysis.CaseManager.RefreshFactStoreFreshness(caseData);
                        UpdateSummary();
                    };
                    worker.RunWorkerAsync();
                }
                else if (config.Get("FactStoreAutoBuild") == "1" && c.FactStore != null && c.FactStore.Count > 0)
                {
                    Logger.Info("Auto Build Fact Store skipped: bundled fact_store.db already loaded.");
                }
                return true;
            }
            catch (Exception ex) { MessageBox.Show("Load Failed: " + ex.Message); Cursor.Current = Cursors.Default; }
            return false;
        }

        private void UpdateSummary()
        {
            int cases = treeHosts.Nodes.Count;
            if (cases == 0)
            {
                lblDashSummary.Text = "";
                return;
            }
            int files = 0;
            var loadedCaseProfileSlots = new System.Collections.Generic.List<string>();
            foreach(TreeNode n in treeHosts.Nodes)
            {
                if (n.Tag is IR_Collect.Analysis.CaseData)
                {
                    var c = (IR_Collect.Analysis.CaseData)n.Tag;
                    var list = c.MftEntries;
                    files += (list != null ? list.Count : 0);
                    if (c.CollectionCoverage != null && !string.IsNullOrWhiteSpace(c.CollectionCoverage.CollectionModeProfile))
                        loadedCaseProfileSlots.Add(CollectionModeProfileHelper.Normalize(c.CollectionCoverage.CollectionModeProfile));
                    else
                        loadedCaseProfileSlots.Add(null);
                }
            }
            string loadedCasesProfilesLine = CollectionModeProfileHelper.FormatDashboardLoadedCollectionProfilesLine(loadedCaseProfileSlots);
            string settingsProfile = CollectionModeProfileHelper.GetActive(config);
            if (string.Equals(settingsProfile, CollectionModeProfileHelper.Standard, StringComparison.Ordinal))
                lblDashSummary.Text = string.Format("Total Cases: {0}\nTotal Files Indexed: {1:N0}{2}", cases, files, loadedCasesProfilesLine);
            else
                lblDashSummary.Text = string.Format(
                    "Settings collection profile (for new Local Collect runs): {0}\nTotal Cases: {1}\nTotal Files Indexed: {2:N0}{3}",
                    settingsProfile,
                    cases,
                    files,
                    loadedCasesProfilesLine);
        }

        private bool IsAdmin()
        {
            using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }

        private void TryRunElevated()
        {
            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = Application.ExecutablePath;
            psi.UseShellExecute = true;
            psi.Verb = "runas";
            try { Process.Start(psi); Application.Exit(); }
            catch (Exception ex) { Logger.Warning("Restart as admin: " + ex.Message); }
        }
    }
}
