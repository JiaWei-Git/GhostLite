using System;
using System.IO;
using System.Text;

namespace GhostLite.Infrastructure
{
    internal sealed class LogMessageEventArgs : EventArgs
    {
        public string Line { get; private set; }

        public LogMessageEventArgs(string line)
        {
            Line = line;
        }
    }

    internal sealed class LogSink
    {
        private const long MaxLogBytes = 2L * 1024L * 1024L;
        private readonly string path;
        private readonly object sync = new object();

        public event EventHandler<LogMessageEventArgs> MessageLogged;
        public Exception LastWriteError { get; private set; }

        public LogSink(string path)
        {
            this.path = path;
        }

        public void Append(string message)
        {
            string line = "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff") + "] " + message;
            lock (sync)
            {
                try
                {
                    RotateIfNeeded();
                    File.AppendAllText(path, line + Environment.NewLine, new UTF8Encoding(false));
                    LastWriteError = null;
                }
                catch (Exception ex)
                {
                    LastWriteError = ex;
                }
            }
            EventHandler<LogMessageEventArgs> handler = MessageLogged;
            if (handler != null)
                handler(this, new LogMessageEventArgs(line));
        }

        private void RotateIfNeeded()
        {
            string directory = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(directory))
                Directory.CreateDirectory(directory);
            FileInfo info = new FileInfo(path);
            if (!info.Exists || info.Length < MaxLogBytes)
                return;
            string previous = path + ".1";
            if (File.Exists(previous))
                File.Delete(previous);
            File.Move(path, previous);
        }
    }
}
