package benchmark

import (
	"testing"

	proto4 "go.sia.tech/core/rhp/v4"
	"go.sia.tech/core/types"
)

func TestBenchmarkCostsCoverAppends(t *testing.T) {
	const sectors = 64
	prices := proto4.HostPrices{
		TipHeight:    100,
		StoragePrice: types.NewCurrency64(100),
		IngressPrice: types.NewCurrency64(100),
		EgressPrice:  types.NewCurrency64(100),
		Collateral:   types.NewCurrency64(200),
	}

	_, proofHeight, priceDuration, err := contractDuration(prices.TipHeight, prices, proto4.HostSettings{})
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, accountFundAmount, renterAllowance, hostCollateral := benchmarkCosts(prices, sectors, priceDuration)

	fc, _ := proto4.NewContract(prices, proto4.RPCFormContractParams{
		Allowance:   renterAllowance,
		Collateral:  hostCollateral,
		ProofHeight: proofHeight,
	}, types.PublicKey{}, types.Address{})
	fc, _, err = proto4.ReviseForFundAccounts(fc, accountFundAmount)
	if err != nil {
		t.Fatal(err)
	}
	for i := range sectors {
		fc, _, err = proto4.ReviseForAppendSectors(fc, prices, types.Hash256{}, 1)
		if err != nil {
			t.Fatalf("failed to append sector %d: %v", i, err)
		}
	}
}
