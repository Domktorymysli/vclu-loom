# behaviors/levelcontrol conformance

Source: Application Cluster Specification 1.6.1, 1.6 Level Control (the PDF text is not in the
repo; behaviour follows connectedhomeip `LevelControlCluster.cpp` at commit `3e201930`, data model
from `data_model/1.4.2/clusters/LevelControl.xml`).

Ported tests (`chip_test.go`), all passing:

| CHIP file | Cases |
|---|---|
| TestLevelControlBase.cpp | 31 of 31 (TestNormalConfigWorks and TestGetters folded into TestCHIPOptionalAttributes) |
| TestLevelControlLighting.cpp | 8 of 8 |
| TestLevelControlOnOff.cpp | 24 of 25; TestWithOnOffClusterLastSettingWins tests CHIP's config builder (no counterpart); TestOnOffChanged steps 3-4 (Shutdown/Startup relinking) not ported: no Shutdown |
| TestLevelControlScenes.cpp | 5 of 5 |

Over the whole stack (`node/light_test.go`): the steps of Test_TC_LVL_2_1, LVL_3_1, LVL_4_1, LVL_5_1
and LVL_6_1 without user prompts, with the waits on the fake clock.

| Implemented | Not implemented |
|---|---|
| CurrentLevel (persisted, quieter reporting once per second), RemainingTime, MinLevel, MaxLevel, Options, OnOffTransitionTime, OnLevel, On/OffTransitionTime, DefaultMoveRate, StartUpCurrentLevel (persisted); all eight commands with transitions on the injected clock; OO and LT features; effect of On/Off on the level; CoupleColorTempToLevel: `OnCoupledLevel` tells Color Control each level the cluster sets while Options has the bit (CHIP's legacy updateCoupledColorTemp; TestCoupledLevel) | Frequency feature (provisional in the spec); delegate callbacks for Options/OnLevel/DefaultMoveRate (changes are notified instead) |

## Deliberate choices

| Where | CHIP | Us | Why |
|---|---|---|---|
| On/Off from a level command | `OnOffCluster::SetOnOff` | `SetOnOffWithTimeReset` | OnTime/OffWaitTime rules of On/Off for level commands |
| Output | LevelControlDelegate::OnLevelChanged | `Config.Output` outside the loop, latest value | architecture decision 1 |
| Command response | SUCCESS when the command is accepted | after the outputs took the values the command set at once (On/Off coupling included); a transition is answered at its start; a failed value (a step too) stops the transition and reverts CurrentLevel to the last confirmed level | decisions of 14.12.2026 (docs/notes/app-api.md); a fade may outlast any client timeout |

## Reporting

CurrentLevel has the Quieter Reporting quality (`quieterReporting=true` in the 1.4.2 XML; the
spec text is not in the repo). As CHIP's QuieterReportingAttribute (LevelControlCluster.cpp,
1000 ms): a change is reportable from null, at the end of a transition, on a command, and at most
once per second during a transition; the other steps are Quiet and only bump the data version.
RemainingTime follows CHIP's rules (start of a transition over 1 s, a command changing it by more
than 10, the change to 0). Over the stack: node TestLightSubscription.
