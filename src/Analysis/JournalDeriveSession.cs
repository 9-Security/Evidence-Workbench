using System;
using System.Collections.Generic;

namespace IR_Collect.Analysis
{
    /// <summary>Shared journal work budget for one UAC derive pass (auth + event journal parsing).</summary>
    public sealed class JournalDeriveSession
    {
        private readonly JournalWorkBudget _budget = new JournalWorkBudget();
        private int _parseDepth;

        public void BeginParsing()
        {
            if (_parseDepth == 0)
            {
                _budget.StartWallClockIfNeeded();
                JournalWorkBudget.SetCurrent(_budget);
            }
            _parseDepth++;
        }

        public void EndParsing()
        {
            if (_parseDepth <= 0)
                return;
            _parseDepth--;
            if (_parseDepth > 0)
                return;
            _budget.PauseWallClock();
            JournalWorkBudget.SetCurrent(null);
            JournalWorkBudget.SetLane(JournalBudgetLane.Shared);
        }

        public void EmitWarnings(List<string> warnings)
        {
            _budget.EmitPendingWarnings(warnings);
        }
    }
}