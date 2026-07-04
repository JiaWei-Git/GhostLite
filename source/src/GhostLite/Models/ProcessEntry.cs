namespace GhostLite.Models
{
    internal sealed class ProcessEntry
    {
        public int Pid { get; set; }
        public int ParentPid { get; set; }
        public string Name { get; set; }

        public ProcessEntry()
        {
            Name = string.Empty;
        }
    }

    internal sealed class InjectionCandidate
    {
        public int Pid { get; private set; }
        public string TargetName { get; private set; }
        public string TargetId { get; private set; }

        public InjectionCandidate(int pid, string targetName)
            : this(pid, targetName, string.Empty)
        {
        }

        public InjectionCandidate(int pid, string targetName, string targetId)
        {
            Pid = pid;
            TargetName = targetName;
            TargetId = targetId ?? string.Empty;
        }
    }
}
