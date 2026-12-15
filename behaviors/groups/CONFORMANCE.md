# behaviors/groups conformance

Source: Application Cluster Specification 1.6.1, 1.3 Groups; statuses follow connectedhomeip
`GroupsClusterImpl.cpp` (commit `3e201930`), revision 4 with GroupNames.

**Minimal.** Group Key Management keeps only the IPK, so no group has a key set: AddGroup and
AddGroupIfIdentifying answer UNSUPPORTED_ACCESS (as CHIP without a key map entry), the group table
stays empty, ViewGroup/RemoveGroup answer NOT_FOUND, GetGroupMembership an empty list.

Ported (`chip_test.go`): the TestGroupsCluster.cpp cases that hold without keys: TestReadAttributes,
TestAddGroupInvalidId, TestAddGroupLongName, TestAddGroup_UnsupportedAccess, TestViewGroup (steps 1, 4),
TestRemoveGroup (NotFound, ConstraintError), TestGetGroupMembership (empty), TestRemoveAllGroups_NoGroups,
TestAddGroupIfIdentifying_InvalidId/_LongName/_UnsupportedAccess. Not ported: the 19 cases that add a
group after SetupKeySet/MapGroupToKeyset. Over the stack: Test_TC_G_2_1.yaml.
