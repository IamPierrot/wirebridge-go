package wirebridge

import "github.com/IamPierrot/wirebridge-go/internal/model"

type (
	PreferenceSpec = model.PreferenceSpec
	PreferenceKind = model.PreferenceKind
	Preferences    = model.Preferences
)

// PreferencePort binds a configurable UDP, TCP or SCTP port. Use Uint for
// both its default and its value in Packet.Preferences. Zero disables the port.
const (
	PreferenceBool   = model.PreferenceBool
	PreferenceUint   = model.PreferenceUint
	PreferenceString = model.PreferenceString
	PreferencePort   = model.PreferencePort
)
