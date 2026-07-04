using System;

namespace GhostLite.Models
{
    internal enum SessionState
    {
        Idle,
        Watching,
        Injecting,
        Active,
        Degraded,
        Stopping,
        Faulted
    }

    internal sealed class CoordinatorStatus : EventArgs
    {
        public SessionState State { get; private set; }
        public string Message { get; private set; }

        public CoordinatorStatus(SessionState state, string message)
        {
            State = state;
            Message = message;
        }
    }
}
