using System.Runtime.Serialization;

namespace GhostLite.Models
{
    [DataContract]
    internal sealed class UiSettings
    {
        [DataMember(Name = "closeToTray", Order = 1)]
        public bool CloseToTray { get; set; }

        public UiSettings()
        {
            CloseToTray = true;
        }

        public void Normalize()
        {
        }
    }
}
