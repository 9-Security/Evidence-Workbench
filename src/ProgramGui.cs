using System.Windows.Forms;

namespace IR_Collect
{
    /// <summary>
    /// GUI launch for the Windows build. Kept out of Program.cs so the analysis-only build
    /// (build/net10, which excludes this file and MainForm*.cs) sees no WinForms type.
    /// </summary>
    internal static class ProgramGui
    {
        internal static void Run()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
        }
    }
}
