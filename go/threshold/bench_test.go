package threshold

import "testing"

// BenchmarkExportBatch exports one index, which builds that index's key. A guardian
// exports a range of indices before the coordinator issues their addresses.
func BenchmarkExportBatch(b *testing.B) {
	for _, profile := range []struct {
		name    string
		profile Profile
	}{{"Regular", Regular}, {"HighVolume", HighVolume}} {
		b.Run(profile.name, func(b *testing.B) {
			s, err := ImportSeed(make([]byte, 32))
			if err != nil {
				b.Fatal(err)
			}
			defer s.Close()
			account := Account{Network: Testnet, Profile: profile.profile}
			for i := uint32(0); b.Loop(); i++ {
				if _, err := s.ExportBatch(account, i, 1); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
