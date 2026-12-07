// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "../contracts/core/BaseDappContract.sol";
import "../contracts/interfaces/IBaseDapp.sol";

interface VmRegistrySecurity {
    function prank(address sender) external;
    function expectRevert(bytes4 selector) external;
    function assume(bool condition) external;
    function store(address target, bytes32 slot, bytes32 value) external;
}

contract BaseDappContractSecurityTest {
    VmRegistrySecurity private constant vm =
        VmRegistrySecurity(address(uint160(uint256(keccak256("hevm cheat code")))));
    address private constant OWNER = address(0x1111);
    address private constant CANDIDATE = address(0x2222);
    address private constant ATTACKER = address(0x3333);
    BaseDappContract private target;

    function setUp() public {
        target = new BaseDappContract(OWNER);
    }

    function test_InitialPendingOwnerIsZeroAndCannotBeAccepted() public {
        require(target.pendingOwner() == address(0), "pending owner must start at zero");
        vm.expectRevert(IBaseDapp.Unauthorized.selector);
        vm.prank(CANDIDATE);
        target.acceptOwnership();
        require(target.owner() == OWNER, "owner changed before nomination");
    }

    function test_OwnerRegistryWriteAndOverwritePreserveOtherKeys() public {
        bytes32 first = bytes32(uint256(1));
        bytes32 second = bytes32(uint256(2));
        vm.prank(OWNER);
        target.updateState(first, hex"0102");
        vm.prank(OWNER);
        target.updateState(second, hex"0304");
        vm.prank(OWNER);
        target.updateState(first, hex"0506");
        require(keccak256(target.getState(first)) == keccak256(hex"0506"), "overwrite failed");
        require(keccak256(target.getState(second)) == keccak256(hex"0304"), "unrelated key changed");
        require(target.owner() == OWNER, "registry write changed owner");
    }

    function test_UnauthorizedRegistryWriteRejectedBeforeKeyValidation() public {
        vm.expectRevert(IBaseDapp.Unauthorized.selector);
        vm.prank(ATTACKER);
        target.updateState(bytes32(0), hex"01");
    }

    function test_ZeroKeyRevertsWithoutLeavingLockEntered() public {
        vm.expectRevert(IBaseDapp.InvalidParameter.selector);
        vm.prank(OWNER);
        target.updateState(bytes32(0), hex"01");
        vm.prank(OWNER);
        target.updateState(bytes32(uint256(1)), hex"02");
        require(keccak256(target.getState(bytes32(uint256(1)))) == keccak256(hex"02"), "lock not restored");
    }

    function test_TwoStepOwnershipRejectsThirdPartyAndRevokesFormerOwner() public {
        vm.prank(OWNER);
        target.transferOwnership(CANDIDATE);
        require(target.owner() == OWNER, "nomination transferred owner immediately");
        require(target.pendingOwner() == CANDIDATE, "nomination missing");
        vm.expectRevert(IBaseDapp.Unauthorized.selector);
        vm.prank(ATTACKER);
        target.acceptOwnership();
        vm.prank(CANDIDATE);
        target.acceptOwnership();
        require(target.owner() == CANDIDATE, "candidate did not become owner");
        require(target.pendingOwner() == address(0), "pending owner not cleared");
        vm.expectRevert(IBaseDapp.Unauthorized.selector);
        vm.prank(OWNER);
        target.updateState(bytes32(uint256(1)), hex"01");
        vm.prank(CANDIDATE);
        target.updateState(bytes32(uint256(1)), hex"02");
    }

    function test_NominationOfZeroAndUnauthorizedNominationRevert() public {
        vm.expectRevert(IBaseDapp.ZeroAddress.selector);
        vm.prank(OWNER);
        target.transferOwnership(address(0));
        vm.expectRevert(IBaseDapp.Unauthorized.selector);
        vm.prank(ATTACKER);
        target.transferOwnership(CANDIDATE);
        require(target.pendingOwner() == address(0), "failed nomination changed storage");
    }

    function test_GuardRejectsAnAlreadyEnteredLock() public {
        // Slot 2 is _locked in this exact source layout. This is a guard unit
        // test using an injected storage state, not a claimed reachable attack.
        vm.store(address(target), bytes32(uint256(2)), bytes32(uint256(2)));
        vm.expectRevert(IBaseDapp.ReentrancyDetected.selector);
        vm.prank(OWNER);
        target.updateState(bytes32(uint256(1)), hex"01");
    }

    function testFuzz_RegistryOwnerRoundtrip(bytes32 key, bytes memory value) public {
        vm.assume(key != bytes32(0));
        vm.assume(value.length <= 1024);
        vm.prank(OWNER);
        target.updateState(key, value);
        require(keccak256(target.getState(key)) == keccak256(value), "registry roundtrip failed");
    }

    function testFuzz_AnyNonOwnerRegistryWriteRejected(address caller, bytes32 key) public {
        vm.assume(caller != OWNER && caller != address(0));
        vm.expectRevert(IBaseDapp.Unauthorized.selector);
        vm.prank(caller);
        target.updateState(key, hex"0102");
    }
}
