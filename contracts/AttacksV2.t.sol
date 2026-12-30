// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// The same attacks as Attacks.t.sol, against the fixed contract DonationDeals.
// Each test now shows the attack is blocked or that the money is never stuck.

import {DonationDeals, IERC20} from "./DonationDeals.sol";
import {UsdCoin, FeeCoin, ReenterCoin} from "./Mocks.sol";

interface Vm {
    function prank(address) external;
    function startPrank(address) external;
    function stopPrank() external;
    function warp(uint256) external;
    function expectRevert() external;
    function expectRevert(bytes calldata) external;
}

contract AttacksOnFixed {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant JUDGE = address(0x111);
    address constant GIVER = address(0xA1);
    address constant CHARITY_A = address(0xC1);
    address constant CHARITY_B = address(0xC2);
    address constant STRANGER = address(0x999);
    bytes32 constant OFFER = 0x1111111111111111111111111111111111111111111111111111111111111111;
    bytes32 constant ANSWER = 0xaaaa000000000000000000000000000000000000000000000000000000000001;
    bytes32 constant REASON = 0xbbbb000000000000000000000000000000000000000000000000000000000001;
    uint64 end;

    function _setUp(address coin, uint256 amount) internal returns (DonationDeals c) {
        address[] memory list = new address[](2);
        (list[0], list[1]) = (CHARITY_A, CHARITY_B);
        c = new DonationDeals(IERC20(coin), list);
        UsdCoin(coin).mint(GIVER, amount);
        vm.prank(GIVER);
        UsdCoin(coin).approve(address(c), amount);
        end = uint64(block.timestamp + 7 days);
    }

    function _open(DonationDeals c, uint256 amount) internal returns (uint256) {
        vm.prank(GIVER);
        return c.open(OFFER, amount, JUDGE, end, 0, GIVER);
    }

    // attack 1 blocked: the judge cannot act after the deadline any more
    function testFix_JudgeCannotPayAfterTheDeadline() public {
        UsdCoin coin = new UsdCoin();
        DonationDeals c = _setUp(address(coin), 100);
        uint256 id = _open(c, 100);
        vm.warp(uint256(end) + 1 hours);
        vm.prank(JUDGE);
        vm.expectRevert("too late");
        c.pay(id, 1, ANSWER);
        vm.prank(JUDGE);
        vm.expectRevert("too late");
        c.refuse(id, REASON);
        vm.prank(STRANGER);
        c.payAfterDeadline(id);
        require(coin.balanceOf(CHARITY_A) == 100 && coin.balanceOf(CHARITY_B) == 0, "the default charity gets it");
        (,, DonationDeals.State s,,,,,) = c.deals(id);
        require(s == DonationDeals.State.PaidByDeadline, "PaidByDeadline");
    }

    // attack 2 blocked: refuse and pay end at the same second
    function testFix_PayAndRefuseEndAtTheSameSecond() public {
        UsdCoin coin = new UsdCoin();
        DonationDeals c = _setUp(address(coin), 200);
        uint256 a = _open(c, 100);
        uint256 b = _open(c, 100);
        vm.warp(uint256(end) - 1);
        vm.prank(JUDGE);
        c.refuse(a, REASON); // one second before the deadline: allowed
        require(coin.balanceOf(GIVER) == 100, "refund paid one second before the deadline");
        vm.warp(end);
        vm.prank(JUDGE);
        vm.expectRevert("too late");
        c.refuse(b, REASON);
        vm.prank(JUDGE);
        vm.expectRevert("too late");
        c.pay(b, 1, ANSWER);
        vm.prank(STRANGER);
        c.payAfterDeadline(b);
        require(coin.balanceOf(CHARITY_A) == 100, "at the deadline the default charity gets it");
    }

    // attack 3 blocked: a blacklisted default charity no longer locks the money for ever
    function testFix_BlacklistedDefaultCharityIsRescuedAfterTheGracePeriod() public {
        UsdCoin coin = new UsdCoin();
        DonationDeals c = _setUp(address(coin), 100);
        uint256 id = _open(c, 100);
        coin.blacklist(CHARITY_A, true);
        vm.warp(uint256(end) + 1);
        vm.expectRevert("token");
        c.payAfterDeadline(id); // the default charity still cannot be paid
        vm.warp(uint256(end) + 30 days - 1);
        vm.prank(STRANGER);
        vm.expectRevert("too early");
        c.saveAfterDeadline(id, 1); // not before the grace period ends
        vm.warp(uint256(end) + 30 days);
        vm.prank(STRANGER);
        vm.expectRevert("charity");
        c.saveAfterDeadline(id, 9); // still only a charity of the fixed list
        vm.prank(STRANGER);
        c.saveAfterDeadline(id, 1); // another charity in the same list
        require(coin.balanceOf(CHARITY_B) == 100 && coin.balanceOf(address(c)) == 0, "money moved, not stuck");
        (,, DonationDeals.State s,,,,,) = c.deals(id);
        require(s == DonationDeals.State.PaidByDeadline, "PaidByDeadline");
        vm.prank(STRANGER);
        vm.expectRevert("already closed");
        c.saveAfterDeadline(id, 1);
    }

    // attack 3b blocked: a blacklisted ifRefused no longer pushes the judge into a dead end
    function testFix_BlacklistedIfRefusedNeverDeadlocks() public {
        UsdCoin coin = new UsdCoin();
        DonationDeals c = _setUp(address(coin), 200);
        uint256 a = _open(c, 100);
        uint256 b = _open(c, 100);
        coin.blacklist(GIVER, true);
        vm.prank(JUDGE);
        vm.expectRevert("token");
        c.refuse(a, REASON); // the refund to the blacklisted giver cannot happen
        vm.prank(JUDGE);
        c.pay(a, 0, ANSWER); // the judge pays a charity before the deadline
        require(coin.balanceOf(CHARITY_A) == 100, "paid a charity");
        vm.warp(end); // for the second deal the judge stays silent
        vm.prank(STRANGER);
        c.payAfterDeadline(b);
        require(coin.balanceOf(CHARITY_A) == 200, "the second deal falls to the default charity");
    }

    // attack 4: the same offerHash may still be opened twice; the two deals stay separate.
    // V2 adds defaultCharity to the Opened event, so one log line names the whole deal.
    function testFix_SameOfferHashTwiceStaysTwoSeparateDeals() public {
        UsdCoin coin = new UsdCoin();
        DonationDeals c = _setUp(address(coin), 300);
        coin.mint(STRANGER, 1);
        vm.startPrank(STRANGER);
        coin.approve(address(c), 1);
        uint256 fake = c.open(OFFER, 1, STRANGER, uint64(block.timestamp + 1 days), 1, STRANGER);
        vm.stopPrank();
        uint256 real = _open(c, 100);
        require(fake == 0 && real == 1 && c.count() == 2, "two ids, same offerHash");
        vm.prank(STRANGER);
        c.refuse(fake, REASON);
        vm.prank(JUDGE);
        c.pay(real, 1, ANSWER);
        require(coin.balanceOf(CHARITY_B) == 100 && coin.balanceOf(STRANGER) == 1, "each deal pays its own way");
    }

    // attack 5: the judge key lost. Same as before (the money falls to the default charity at the deadline)
    // and the giver still cannot cancel; the deadline is still capped at 365 days.
    function testFix_JudgeKeyLostFallsToTheDefaultCharity() public {
        UsdCoin coin = new UsdCoin();
        DonationDeals c = _setUp(address(coin), 100);
        vm.prank(GIVER);
        vm.expectRevert("deadline");
        c.open(OFFER, 1, JUDGE, uint64(block.timestamp + 365 days + 1), 0, GIVER);
        uint256 id = _open(c, 100);
        vm.warp(uint256(end) - 1);
        vm.expectRevert("too early");
        c.payAfterDeadline(id);
        vm.expectRevert("too early");
        c.saveAfterDeadline(id, 1);
        vm.prank(STRANGER);
        vm.expectRevert("not the judge");
        c.pay(id, 0, ANSWER);
        vm.prank(GIVER);
        vm.expectRevert("too early");
        c.payAfterDeadline(id);
        require(coin.balanceOf(GIVER) == 0, "no early exit for the giver");
        vm.warp(end);
        vm.prank(STRANGER);
        c.payAfterDeadline(id);
        require(coin.balanceOf(CHARITY_A) == 100, "default charity at the deadline");
    }

    // attack 6 blocked: the token's decimals are stored and can be read
    function testFix_DecimalsAndChainIdAreExposed() public {
        UsdCoin coin = new UsdCoin();
        DonationDeals c = _setUp(address(coin), 1);
        require(c.tokenDecimals() == 6, "decimals of USDC");
        require(c.chainId() == block.chainid, "chain id at deployment");
        require(c.charityCount() == 2, "charity count");
        uint256 id = _open(c, 1); // still 0.000001 USDC: a reader now knows the scale (1e6 = 1 USDC)
        (, , , , uint256 amt, , , ) = c.deals(id);
        require(amt == 1 && amt * 1e6 / (10 ** c.tokenDecimals()) == 1e6 / 1e6 * 1, "1 unit = 1e-6 USDC");
    }

    // attack 7 blocked: the record carries the chain id (the charity address itself still cannot be checked on-chain)
    function testFix_ChainIdIsInTheContract() public {
        UsdCoin coin = new UsdCoin();
        DonationDeals c = _setUp(address(coin), 100);
        _open(c, 100);
        require(c.chainId() == block.chainid && c.chainId() != 0, "chain id readable");
        (bool ok,) = address(c).staticcall(abi.encodeWithSignature("charityCount()"));
        require(ok, "charity list length readable");
    }

    // attack 8: reentrancy through a token callback, into the same deal: refused (state set first)
    function testFix_ReentrancyOnTheSameDealIsRefused() public {
        ReenterCoin coin = new ReenterCoin();
        address[] memory list = new address[](2);
        (list[0], list[1]) = (CHARITY_A, CHARITY_B);
        DonationDeals c = new DonationDeals(IERC20(address(coin)), list);
        coin.mint(GIVER, 100);
        vm.prank(GIVER);
        coin.approve(address(c), 100);
        vm.prank(GIVER);
        uint256 id = c.open(OFFER, 100, JUDGE, uint64(block.timestamp + 7 days), 0, GIVER);
        coin.setTarget(address(c), id);
        vm.warp(block.timestamp + 8 days);
        c.payAfterDeadline(id);
        require(coin.attempts() == 1 && coin.successes() == 0, "the inner call was refused");
        require(coin.balanceOf(CHARITY_A) == 100 && coin.balanceOf(address(c)) == 0, "paid once");
    }

    // attack 8b: reentrancy into another deal: harmless, the other deal is settled by its own rules
    function testFix_ReentrancyIntoAnotherDealKeepsEachDealWhole() public {
        ReenterCoin coin = new ReenterCoin();
        address[] memory list = new address[](2);
        (list[0], list[1]) = (CHARITY_A, CHARITY_B);
        DonationDeals c = new DonationDeals(IERC20(address(coin)), list);
        coin.mint(GIVER, 200);
        vm.prank(GIVER);
        coin.approve(address(c), 200);
        vm.startPrank(GIVER);
        uint256 a = c.open(OFFER, 100, JUDGE, uint64(block.timestamp + 7 days), 0, GIVER);
        uint256 b = c.open(OFFER, 100, JUDGE, uint64(block.timestamp + 7 days), 1, GIVER);
        vm.stopPrank();
        coin.setTarget(address(c), b);
        vm.warp(block.timestamp + 8 days);
        c.payAfterDeadline(a); // during this transfer the token settles deal b
        require(coin.attempts() == 1 && coin.successes() == 1, "the other deal was closed inside the callback");
        require(coin.balanceOf(CHARITY_A) == 100 && coin.balanceOf(CHARITY_B) == 100 && coin.balanceOf(address(c)) == 0, "both paid, nothing left");
        (,, DonationDeals.State sa,,,,,) = c.deals(a);
        (,, DonationDeals.State sb,,,,,) = c.deals(b);
        require(sa == DonationDeals.State.PaidByDeadline && sb == DonationDeals.State.PaidByDeadline, "both PaidByDeadline");
    }

    // attack 9 blocked: a token that keeps a fee is refused at open, so nothing is recorded that cannot be paid
    function testFix_FeeTakingTokenIsRefusedAtOpen() public {
        FeeCoin coin = new FeeCoin();
        address[] memory list = new address[](2);
        (list[0], list[1]) = (CHARITY_A, CHARITY_B);
        DonationDeals c = new DonationDeals(IERC20(address(coin)), list);
        coin.mint(GIVER, 100);
        vm.prank(GIVER);
        coin.approve(address(c), 100);
        vm.prank(GIVER);
        vm.expectRevert("fee on transfer");
        c.open(OFFER, 100, JUDGE, uint64(block.timestamp + 7 days), 0, GIVER);
        require(c.count() == 0 && coin.balanceOf(address(c)) == 0 && coin.balanceOf(GIVER) == 100, "nothing kept, nothing lost");
    }

    // attack 10 blocked: a payment must commit to an answer hash
    function testFix_PayNeedsAnAnswerHash() public {
        UsdCoin coin = new UsdCoin();
        DonationDeals c = _setUp(address(coin), 100);
        uint256 id = _open(c, 100);
        vm.prank(JUDGE);
        vm.expectRevert("give the answer");
        c.pay(id, 0, bytes32(0));
        vm.prank(JUDGE);
        c.pay(id, 0, ANSWER);
        (,, DonationDeals.State s,,,,, bytes32 ev) = c.deals(id);
        require(s == DonationDeals.State.Paid && ev == ANSWER, "the answer hash is in the record");
    }

    // attack 11 blocked: readable errors instead of a Solidity panic
    function testFix_OutOfRangeCharityAndUnknownDealGiveReadableErrors() public {
        UsdCoin coin = new UsdCoin();
        DonationDeals c = _setUp(address(coin), 100);
        uint256 id = _open(c, 100);
        vm.prank(JUDGE);
        vm.expectRevert("charity");
        c.pay(id, 7, ANSWER);
        vm.expectRevert("no such deal");
        c.payAfterDeadline(7);
        vm.expectRevert("no such deal");
        c.saveAfterDeadline(7, 0);
        vm.prank(JUDGE);
        vm.expectRevert("no such deal");
        c.refuse(7, REASON);
    }

    // attack 12 blocked: the contract cannot be its own judge
    function testFix_TheContractCannotBeTheJudge() public {
        UsdCoin coin = new UsdCoin();
        DonationDeals c = _setUp(address(coin), 100);
        vm.prank(GIVER);
        vm.expectRevert("empty");
        c.open(OFFER, 100, address(c), end, 0, GIVER);
    }

    // constructor keeps its guards
    function testFix_ConstructorNeedsARealTokenWithDecimalsAndAList() public {
        UsdCoin coin = new UsdCoin();
        address[] memory list = _twoCharities();
        address[] memory empty = new address[](0);
        address[] memory zeroed = _twoCharities();
        zeroed[1] = address(0);
        NoDecimals nd = new NoDecimals();
        vm.expectRevert("no token");
        new DonationDeals(IERC20(address(0x1234)), list);
        vm.expectRevert("charities");
        new DonationDeals(IERC20(address(coin)), empty);
        vm.expectRevert("charity");
        new DonationDeals(IERC20(address(coin)), zeroed);
        vm.expectRevert("decimals");
        new DonationDeals(IERC20(address(nd)), list);
    }

    function _twoCharities() internal pure returns (address[] memory list) {
        list = new address[](2);
        (list[0], list[1]) = (CHARITY_A, CHARITY_B);
    }
}

contract NoDecimals {
    function transfer(address, uint256) external pure returns (bool) { return true; }
}
