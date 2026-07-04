using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace GhostLite
{
    internal static class Program
    {
        [STAThread]
        private static void Main(string[] args)
        {
            System.Windows.Forms.Application.EnableVisualStyles();
            System.Windows.Forms.Application.SetCompatibleTextRenderingDefault(false);
            string root = AppDomain.CurrentDomain.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
            bool createdNew;

            using (Mutex instance = new Mutex(true, "Local\\GhostLite-2.0", out createdNew))
            {
                if (!createdNew)
                {
                    MessageBox.Show("Ghost Lite 已经在运行。", "Ghost Lite", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }

                try
                {
                    if (args.Length == 2 && string.Equals(args[0], "--smoke-drop", StringComparison.OrdinalIgnoreCase))
                    {
                        using (MainForm smokeForm = new MainForm(root))
                            smokeForm.RunDropSmokeTest(args[1]);
                        return;
                    }

                    MainForm form = new MainForm(root);
                    if (args.Length >= 2 && string.Equals(args[0], "--integration-launch", StringComparison.OrdinalIgnoreCase))
                    {
                        int duration = 15000;
                        if (args.Length >= 3)
                            int.TryParse(args[2], out duration);
                        string launchArguments = args.Length >= 4 ? args[3] : string.Empty;
                        form.ConfigureLaunchIntegrationTest(args[1], launchArguments, duration);
                    }
                    else if (args.Length >= 1 &&
                        string.Equals(args[0], "--integration-codex-existing", StringComparison.OrdinalIgnoreCase))
                    {
                        int duration = 15000;
                        if (args.Length >= 2)
                            int.TryParse(args[1], out duration);
                        form.ConfigureCodexIntegrationTest(duration);
                    }
                    else if (args.Length >= 1 &&
                        string.Equals(args[0], "--integration-codex-launch", StringComparison.OrdinalIgnoreCase))
                    {
                        int duration = 15000;
                        if (args.Length >= 2)
                            int.TryParse(args[1], out duration);
                        form.ConfigureCodexLaunchIntegrationTest(duration);
                    }
                    else if (args.Length >= 1 &&
                        string.Equals(args[0], "--start-codex", StringComparison.OrdinalIgnoreCase))
                    {
                        form.ConfigureCodexAutoStart();
                    }
                    System.Windows.Forms.Application.Run(form);
                }
                catch (Exception ex)
                {
                    string message = ex.Message + Environment.NewLine + Environment.NewLine +
                        "详细信息已写入 data\\GhostLite-crash.log";
                    try
                    {
                        string data = Path.Combine(root, "data");
                        Directory.CreateDirectory(data);
                        File.AppendAllText(
                            Path.Combine(data, "GhostLite-crash.log"),
                            DateTime.Now.ToString("s") + Environment.NewLine + ex + Environment.NewLine,
                            new UTF8Encoding(false));
                    }
                    catch
                    {
                    }
                    MessageBox.Show(message, "Ghost Lite 启动失败", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }
    }
}
