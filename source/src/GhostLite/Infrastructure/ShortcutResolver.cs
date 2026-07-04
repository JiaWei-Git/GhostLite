using System;
using System.Reflection;
using System.Runtime.InteropServices;

namespace GhostLite.Infrastructure
{
    internal static class ShortcutResolver
    {
        public static void Resolve(string shortcutPath, out string targetPath, out string arguments)
        {
            Type shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType == null)
                throw new InvalidOperationException("Windows shortcut support is unavailable.");

            object shell = Activator.CreateInstance(shellType);
            object shortcut = null;
            try
            {
                shortcut = shellType.InvokeMember(
                    "CreateShortcut",
                    BindingFlags.InvokeMethod,
                    null,
                    shell,
                    new object[] { shortcutPath });
                Type shortcutType = shortcut.GetType();
                targetPath = Convert.ToString(shortcutType.InvokeMember(
                    "TargetPath", BindingFlags.GetProperty, null, shortcut, null));
                arguments = Convert.ToString(shortcutType.InvokeMember(
                    "Arguments", BindingFlags.GetProperty, null, shortcut, null));
            }
            finally
            {
                if (shortcut != null && Marshal.IsComObject(shortcut))
                    Marshal.FinalReleaseComObject(shortcut);
                if (shell != null && Marshal.IsComObject(shell))
                    Marshal.FinalReleaseComObject(shell);
            }
        }
    }
}
