// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// The 8 tests of contracts/DonationDeals.t.sol, unchanged in meaning, run against the fixed contract
// DonationDeals. Only two things differ: a payment now carries an answer hash, and the token is UsdCoin
// (6 decimals like USDC) instead of the test Coin.

import {DonationDeals, IERC20} from "./DonationDeals.sol";
import {UsdCoin} from "./Mocks.sol";

interface Vm {
    function prank(address) external;
    function warp(uint256) external;
    function expectRevert(bytes calldata) external;
    function assume(bool) external;
}

contract DonationDealsTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    UsdCoin coin;
    DonationDeals c;
    address constant JUDGE = address(0x111);
    address constant A = address(0xA1);
    address constant B = address(0xB1);
    bytes32 constant OFFER = 0x1111111111111111111111111111111111111111111111111111111111111111;
    bytes32 constant ANSWER = 0x3333333333333333333333333333333333333333333333333333333333333333;
    uint64 end;

    function setUp() public {
        coin = new UsdCoin();
        address[] memory list = new address[](2);
        (list[0], list[1]) = (A, B);
        c = new DonationDeals(IERC20(address(coin)), list);
        coin.mint(address(this), 1000);
        coin.approve(address(c), 1000);
        end = uint64(block.timestamp + 7 days);
    }

    function lock() internal returns (uint256) { return c.open(OFFER, 100, JUDGE, end, 0, address(this)); }

    function testMoneyIsLockedBeforeTheAnswer() public {
        lock();
        require(coin.balanceOf(address(c)) == 100 && coin.balanceOf(address(this)) == 900, "locked");
        (, , DonationDeals.State s, , uint256 n, , bytes32 h, ) = c.deals(0);
        require(s == DonationDeals.State.Locked && n == 100 && h == OFFER && c.count() == 1, "record");
    }

    function testKeptDealPaysTheChosenCharityOnce() public {
        uint256 id = lock();
        vm.prank(JUDGE); c.pay(id, 1, ANSWER);
        require(coin.balanceOf(B) == 100 && coin.balanceOf(address(c)) == 0, "paid");
        vm.prank(JUDGE); vm.expectRevert("already closed"); c.pay(id, 0, ANSWER);
        vm.warp(end); vm.expectRevert("already closed"); c.payAfterDeadline(id);
    }

    function testSilencePaysTheDefaultCharity() public {
        uint256 id = lock();
        vm.expectRevert("too early"); c.payAfterDeadline(id);
        vm.warp(end);
        vm.prank(JUDGE); vm.expectRevert("too late"); c.refuse(id, ANSWER);
        vm.prank(address(0x999)); c.payAfterDeadline(id);
        require(coin.balanceOf(A) == 100, "default");
    }

    function testRefusalNeedsAReasonAndGoesWhereItWasAnnounced() public {
        uint256 id = lock();
        vm.prank(JUDGE); vm.expectRevert("give a reason"); c.refuse(id, 0);
        vm.prank(JUDGE); c.refuse(id, bytes32(uint256(7)));
        require(coin.balanceOf(address(this)) == 1000, "announced receiver");
        (, , DonationDeals.State s, , , , , bytes32 why) = c.deals(id);
        require(s == DonationDeals.State.Refused && why == bytes32(uint256(7)), "public reason");
    }

    function testOnlyTheJudgeDecides(address who) public {
        vm.assume(who != JUDGE);
        uint256 id = lock();
        vm.prank(who); vm.expectRevert("not the judge"); c.pay(id, 0, ANSWER);
        vm.prank(who); vm.expectRevert("not the judge"); c.refuse(id, ANSWER);
    }

    function testDealsNeverUseEachOthersMoney(uint8 x, uint8 y) public {
        uint256 a = uint256(x) + 1;
        uint256 b = uint256(y) + 1;
        uint256 one = c.open(OFFER, a, JUDGE, end, 0, address(this));
        c.open(OFFER, b, JUDGE, end, 0, address(this));
        vm.prank(JUDGE); c.pay(one, 0, ANSWER);
        require(coin.balanceOf(A) == a && coin.balanceOf(address(c)) == b, "separate");
    }

    function testABrokenTokenChangesNothing() public {
        uint256 id = lock();
        coin.setBroken();
        vm.prank(JUDGE); vm.expectRevert("token"); c.pay(id, 0, ANSWER);
        (, , DonationDeals.State s, , , , , ) = c.deals(id);
        require(s == DonationDeals.State.Locked, "still locked");
    }

    function testBadOffersAreRejected() public {
        vm.expectRevert("empty"); c.open(0, 1, JUDGE, end, 0, A);
        vm.expectRevert("deadline"); c.open(OFFER, 1, JUDGE, uint64(block.timestamp), 0, A);
        vm.expectRevert("receiver"); c.open(OFFER, 1, JUDGE, end, 9, A);
    }
}
