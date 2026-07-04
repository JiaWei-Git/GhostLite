using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using GhostLite.Models;

namespace GhostLite.Infrastructure
{
    internal sealed class ProcessTreeMonitor
    {
        private sealed class Observation
        {
            public DateTime FirstSeenUtc;
            public bool Attempted;
        }

        private readonly Dictionary<int, Observation> observations = new Dictionary<int, Observation>();
        private readonly TimeSpan gracePeriod;

        public ProcessTreeMonitor(TimeSpan gracePeriod)
        {
            this.gracePeriod = gracePeriod;
        }

        public IList<InjectionCandidate> FindDue(
            IList<ProcessEntry> snapshot,
            IEnumerable<TargetItem> activeTargets,
            DateTime nowUtc)
        {
            return FindDue(snapshot, activeTargets, nowUtc, new int[0]);
        }

        public IList<InjectionCandidate> FindDue(
            IList<ProcessEntry> snapshot,
            IEnumerable<TargetItem> activeTargets,
            DateTime nowUtc,
            IEnumerable<int> excludedPids)
        {
            List<InjectionCandidate> due = new List<InjectionCandidate>();
            HashSet<int> livePids = new HashSet<int>(snapshot.Select(delegate(ProcessEntry item) { return item.Pid; }));
            HashSet<int> excluded = new HashSet<int>(excludedPids ?? new int[0]);
            RemoveExited(livePids);

            foreach (TargetItem target in activeTargets)
            {
                string targetName = target.ExecutableName;
                foreach (int pid in GetTargetPids(snapshot, target))
                {
                    if (excluded.Contains(pid))
                        continue;
                    Observation observation;
                    if (!observations.TryGetValue(pid, out observation))
                    {
                        observations[pid] = new Observation { FirstSeenUtc = nowUtc };
                        continue;
                    }
                    if (!observation.Attempted && nowUtc - observation.FirstSeenUtc >= gracePeriod)
                    {
                        observation.Attempted = true;
                        due.Add(new InjectionCandidate(pid, targetName, target.Id));
                    }
                }
            }
            return due;
        }

        public IList<InjectionCandidate> FindImmediateNameMatches(
            IList<ProcessEntry> snapshot,
            IEnumerable<TargetItem> targets,
            IEnumerable<int> excludedPids,
            DateTime nowUtc)
        {
            List<InjectionCandidate> due = new List<InjectionCandidate>();
            HashSet<int> livePids = new HashSet<int>(snapshot.Select(delegate(ProcessEntry item) { return item.Pid; }));
            HashSet<int> excluded = new HashSet<int>(excludedPids ?? new int[0]);
            RemoveExited(livePids);
            foreach (TargetItem target in targets)
            {
                string name = target.ExecutableName;
                foreach (int pid in GetTargetPids(snapshot, target))
                {
                    if (excluded.Contains(pid) || observations.ContainsKey(pid))
                        continue;
                    observations[pid] = new Observation { FirstSeenUtc = nowUtc, Attempted = true };
                    due.Add(new InjectionCandidate(pid, name, target.Id));
                }
            }
            return due;
        }

        public void MarkAttempted(int pid)
        {
            Observation observation;
            if (!observations.TryGetValue(pid, out observation))
            {
                observation = new Observation { FirstSeenUtc = DateTime.UtcNow };
                observations[pid] = observation;
            }
            observation.Attempted = true;
        }

        public void Reset()
        {
            observations.Clear();
        }

        private void RemoveExited(HashSet<int> livePids)
        {
            int[] stale = observations.Keys.Where(delegate(int pid) { return !livePids.Contains(pid); }).ToArray();
            for (int i = 0; i < stale.Length; i++)
                observations.Remove(stale[i]);
        }

        public static IEnumerable<int> ExpandTree(IList<ProcessEntry> snapshot, IEnumerable<int> roots)
        {
            HashSet<int> result = new HashSet<int>(roots);
            Queue<int> pending = new Queue<int>(result);
            Dictionary<int, List<int>> children = new Dictionary<int, List<int>>();

            for (int i = 0; i < snapshot.Count; i++)
            {
                List<int> list;
                if (!children.TryGetValue(snapshot[i].ParentPid, out list))
                {
                    list = new List<int>();
                    children[snapshot[i].ParentPid] = list;
                }
                list.Add(snapshot[i].Pid);
            }

            while (pending.Count > 0)
            {
                int parent = pending.Dequeue();
                List<int> list;
                if (!children.TryGetValue(parent, out list))
                    continue;
                for (int i = 0; i < list.Count; i++)
                {
                    if (result.Add(list[i]))
                        pending.Enqueue(list[i]);
                }
            }
            return result;
        }

        public static IEnumerable<int> GetTargetPids(IList<ProcessEntry> snapshot, TargetItem target)
        {
            string targetName = target == null ? string.Empty : target.ExecutableName;
            int[] roots = snapshot
                .Where(delegate(ProcessEntry item)
                {
                    return string.Equals(item.Name, targetName, StringComparison.OrdinalIgnoreCase);
                })
                .Select(delegate(ProcessEntry item) { return item.Pid; })
                .ToArray();
            return target != null && target.IncludeDescendants
                ? ExpandTree(snapshot, roots)
                : roots;
        }
    }
}
