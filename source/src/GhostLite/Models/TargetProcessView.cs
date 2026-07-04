namespace GhostLite.Models
{
    internal sealed class TargetProcessView
    {
        public string TargetId { get; set; }
        public int Pid { get; set; }
        public int ParentPid { get; set; }
        public string Name { get; set; }
        public string Path { get; set; }
        public string NetworkStatus { get; set; }
        public string NetworkDetail { get; set; }

        public TargetProcessView()
        {
            TargetId = string.Empty;
            Name = string.Empty;
            Path = string.Empty;
            NetworkStatus = string.Empty;
            NetworkDetail = string.Empty;
        }
    }
}
