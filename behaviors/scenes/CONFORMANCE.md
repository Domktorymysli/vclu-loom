# behaviors/scenes conformance

Source: Application Cluster Specification 1.6.1, 1.4 Scenes Management; statuses follow
connectedhomeip `ScenesManagementCluster.cpp` (commit `3e201930`).

**Minimal.** Only group 0 exists (no group keys, see behaviors/groups), so any other GroupID is
INVALID_COMMAND. Scene table per fabric, persisted, (16-1)/2 scenes per fabric as CHIP's default,
SceneNames feature. On/Off and Level Control are the extension field set handlers; the global scene
(group 0, scene 0) serves OffWithEffect / OnWithRecallGlobalScene.

Ported (`chip_test.go`), with group 0 standing for CHIP's mocked existing group: AddScene with On/Off
pairs (476, 508), AttributesTest, AddScene success/modify, invalid group (AddScene, RemoveAllScenes,
GetSceneMembership, CopyScene), Remove/RemoveAll/ViewScene not found, GetSceneMembership, StoreScene,
RecallScene and not found, resource exhausted (AddScene, StoreScene), CopyScene and not found and
overwrite, fabric scoping, fabric removal, persistence, transition time and name limits,
RemainingCapacityUpdatesAcrossFabrics (1743: RemainingCapacity and AddScene/StoreScene room are the
fabric's share, at most what is left of the endpoint's table, as CHIP's FabricTableImpl).

| Not implemented | Why |
|---|---|
| groups other than 0; GroupRemovalRemovesScenes, CopyAllScenes across groups | no group table |
| SceneValid cleared when a scene attribute changes outside a recall | needs change hooks from On/Off and Level Control |
| FabricSceneInfo entries of other fabrics in a non-filtered read | only the accessing fabric's entry is returned (fabric-sensitive fields cannot be omitted by the generated encoder) |
| RecallSceneInvalidatesOtherFabrics | not ported yet |

DuplicateFieldSets (1683) is ported: the last set of a cluster wins. Pairs are type-checked at
AddScene (`endpoint.SceneU8`: only ValueUnsigned8; another field INVALID_COMMAND, out of range
CONSTRAINT_ERROR; CHIP's codegen validator, our status choice).
