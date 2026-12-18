package devices

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	cc "github.com/Domktorymysli/vclu-loom/clusters/colorcontrol"
	"github.com/Domktorymysli/vclu-loom/clusters/onoff"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
)

// colorFeatures are the Color Control features a device type can make mandatory.
var colorFeatures = map[string]cc.Feature{"HueSaturation": cc.FeatureHueSaturation, "XY": cc.FeatureXY,
	"ColorTemperature": cc.FeatureColorTemperature, "EnhancedHue": cc.FeatureEnhancedHue, "ColorLoop": cc.FeatureColorLoop}

// deviceTypeXML is the part of a connectedhomeip data_model device type we check.
type deviceTypeXML struct {
	ID       string `xml:"id,attr"`
	Revision int    `xml:"revision,attr"`
	Clusters []struct {
		ID        string    `xml:"id,attr"`
		Side      string    `xml:"side,attr"`
		Mandatory *struct { // <mandatoryConform/> without a condition
			Inner []byte `xml:",innerxml"`
		} `xml:"mandatoryConform"`
		Features []struct {
			Name      string    `xml:"name,attr"`
			Mandatory *struct{} `xml:"mandatoryConform"`
		} `xml:"features>feature"`
		Commands []struct {
			ID        string    `xml:"id,attr"`
			Mandatory *struct{} `xml:"mandatoryConform"`
		} `xml:"commands>command"`
	} `xml:"clusters>cluster"`
}

func num(t *testing.T, s string) uint32 {
	v, err := strconv.ParseUint(s, 0, 32)
	if err != nil {
		t.Fatal(err)
	}
	return uint32(v)
}

// Each device is checked against its Device Library XML (data_model/1.4.2/device_types,
// fetched by make data-model; skipped when absent):
// device type ID and revision, every unconditionally mandatory server cluster, its
// mandatory features (On/Off Lighting) and commands (Identify TriggerEffect).
func TestDeviceLibrary(t *testing.T) {
	const dir = "../out/chip-data-model/1.4.2/device_types"
	if _, err := os.Stat(dir); err != nil {
		t.Skip("data model not fetched; run make data-model")
	}
	env := func() *endpoint.Env { e, _, _ := et.Env(nil); return e }
	temp, _ := NewTemperatureSensor(env(), SensorConfig{})
	hum, _ := NewHumiditySensor(env(), SensorConfig{})
	sw, _ := NewGenericSwitch(env(), SensorConfig{})
	cover, _ := NewWindowCovering(env(), coverConfig(false))
	th, _ := NewThermostat(env(), ThermostatConfig{})
	lux, _ := NewLightSensor(env(), LightSensorConfig{})
	for file, e := range map[string]*endpoint.Endpoint{
		"OnOffLight.xml":         NewOnOffLight(env(), OnOffConfig{}).Endpoint,
		"DimmableLight.xml":      NewDimmableLight(env(), LightConfig{}).Endpoint,
		"OnOffPlug-inUnit.xml":   NewOnOffPlugInUnit(env(), OnOffConfig{}).Endpoint,
		"TemperatureSensor.xml":  temp.Endpoint,
		"HumiditySensor.xml":     hum.Endpoint,
		"ContactSensor.xml":      NewContactSensor(env(), SensorConfig{}).Endpoint,
		"OccupancySensor.xml":    NewOccupancySensor(env(), SensorConfig{}).Endpoint,
		"GenericSwitch.xml":      sw.Endpoint,
		"WindowCovering.xml":     cover.Endpoint,
		"Thermostat.xml":         th.Endpoint,
		"Fan.xml":                NewFan(env(), FanConfig{}).Endpoint,
		"ExtendedColorLight.xml": NewExtendedColorLight(env(), ColorLightConfig{}).Endpoint,
		"LightSensor.xml":        lux.Endpoint,
	} {
		b, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		var dt deviceTypeXML
		if err := xml.Unmarshal(b, &dt); err != nil {
			t.Fatal(err)
		}
		if len(e.Types) != 1 || e.Types[0].ID != num(t, dt.ID) || int(e.Types[0].Revision) != dt.Revision {
			t.Errorf("%s: device type %+v, XML %s rev %d", file, e.Types, dt.ID, dt.Revision)
		}
		servers := map[uint32]im.Cluster{}
		for _, c := range e.Clusters() {
			servers[c.Info().ID] = c
		}
		for _, c := range dt.Clusters {
			if c.Side != "server" || c.Mandatory == nil || len(c.Mandatory.Inner) > 0 {
				continue
			}
			s, ok := servers[num(t, c.ID)]
			if !ok {
				t.Errorf("%s: mandatory cluster %s missing", file, c.ID)
				continue
			}
			for _, f := range c.Features {
				if f.Mandatory != nil && f.Name == "Lighting" && s.Info().FeatureMap&uint32(onoff.FeatureLighting) == 0 {
					t.Errorf("%s: cluster %s without Lighting", file, c.ID)
				}
				if bit, ok := colorFeatures[f.Name]; ok && f.Mandatory != nil && s.Info().FeatureMap&uint32(bit) == 0 {
					t.Errorf("%s: cluster %s without %s", file, c.ID, f.Name)
				}
			}
			for _, cmd := range c.Commands {
				if cmd.Mandatory != nil && !slices.ContainsFunc(s.Info().Accepted, func(a im.CommandInfo) bool { return a.ID == num(t, cmd.ID) }) {
					t.Errorf("%s: cluster %s without command %s", file, c.ID, cmd.ID)
				}
			}
		}
	}
}
