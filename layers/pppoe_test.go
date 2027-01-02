// Copyright 2026 The GoPacket Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file in the root of the source
// tree.
package layers

import (
	"testing"

	"github.com/google/gopacket"
)

func TestPPPoECodeString(t *testing.T) {
	tests := []struct {
		code PPPoECode
		want string
	}{
		{PPPoECodePADI, "PADI"},
		{PPPoECodePADO, "PADO"},
		{PPPoECodePADR, "PADR"},
		{PPPoECodePADS, "PADS"},
		{PPPoECodePADT, "PADT"},
	}
	for _, tt := range tests {
		if got := tt.code.String(); got != tt.want {
			t.Errorf("PPPoECode(%d).String() = %q, want %q", uint8(tt.code), got, tt.want)
		}
	}
}

func TestDecodePPPoEDiscovery(t *testing.T) {
	// Ethernet broadcast with a PPPoE PADI carrying an empty Service-Name tag.
	data := []byte{
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
		0x88, 0x63,
		0x11, 0x09, 0x00, 0x00, 0x00, 0x04,
		0x01, 0x01, 0x00, 0x00,
	}
	p := gopacket.NewPacket(data, LinkTypeEthernet, gopacket.Default)
	if p.ErrorLayer() != nil {
		t.Fatal("Failed to decode packet:", p.ErrorLayer().Error())
	}
	checkLayers(p, []gopacket.LayerType{LayerTypeEthernet, LayerTypePPPoE, gopacket.LayerTypePayload}, t)
	pppoe := p.Layer(LayerTypePPPoE).(*PPPoE)
	if pppoe.Code != PPPoECodePADI {
		t.Errorf("Code = %v, want %v", pppoe.Code, PPPoECodePADI)
	}
	if pppoe.Code.String() != "PADI" {
		t.Errorf("Code.String() = %q, want PADI", pppoe.Code.String())
	}
}
