using System;
using System.IO;
using System.Runtime.Serialization;

namespace GhostLite.Models
{
    [DataContract]
    internal sealed class TargetItem
    {
        [DataMember(Name = "Id", Order = 1)]
        public string Id { get; set; }

        [DataMember(Name = "Name", Order = 2)]
        public string Name { get; set; }

        [DataMember(Name = "Path", Order = 3)]
        public string Path { get; set; }

        [DataMember(Name = "Args", Order = 4)]
        public string Args { get; set; }

        [DataMember(Name = "AddedAt", Order = 5)]
        public string AddedAt { get; set; }

        [DataMember(Name = "Aumid", Order = 6)]
        public string Aumid { get; set; }

        [DataMember(Name = "ProcessScope", Order = 7)]
        public string ProcessScope { get; set; }

        public bool IsPackagedApp
        {
            get { return !string.IsNullOrWhiteSpace(Aumid); }
        }

        public bool IncludeDescendants
        {
            get
            {
                if (string.Equals(ProcessScope, "name", StringComparison.OrdinalIgnoreCase))
                    return false;
                if (string.Equals(ProcessScope, "tree", StringComparison.OrdinalIgnoreCase))
                    return true;
                return !IsPackagedApp;
            }
        }

        public string ExecutableName
        {
            get
            {
                if (!string.IsNullOrWhiteSpace(Name))
                    return System.IO.Path.GetFileName(Name);
                return System.IO.Path.GetFileName(Path ?? string.Empty);
            }
        }

        public TargetItem()
        {
            Id = Guid.NewGuid().ToString("D");
            Name = string.Empty;
            Path = string.Empty;
            Args = string.Empty;
            AddedAt = DateTime.Now.ToString("s");
            Aumid = string.Empty;
            ProcessScope = string.Empty;
        }

        public void Normalize()
        {
            if (string.IsNullOrWhiteSpace(Id))
                Id = Guid.NewGuid().ToString("D");
            if (string.IsNullOrWhiteSpace(Name) && !string.IsNullOrWhiteSpace(Path))
                Name = System.IO.Path.GetFileName(Path);
            if (Name == null)
                Name = string.Empty;
            if (Path == null)
                Path = string.Empty;
            if (Args == null)
                Args = string.Empty;
            if (Aumid == null)
                Aumid = string.Empty;
            if (!string.Equals(ProcessScope, "tree", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(ProcessScope, "name", StringComparison.OrdinalIgnoreCase))
                ProcessScope = IsPackagedApp ? "name" : "tree";
            if (string.IsNullOrWhiteSpace(AddedAt))
                AddedAt = DateTime.Now.ToString("s");
        }
    }
}
