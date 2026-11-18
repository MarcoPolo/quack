"""Add the direct-v2 Version Information parameter to the pinned HQ fixture."""
import shutil
import pathlib
import sys

module, scratch = map(pathlib.Path, sys.argv[1:])
fixture = scratch / "quic-go-module"
shutil.copytree(module, fixture)
source = fixture / "internal/handshake/crypto_setup.go"
code = source.read_text().replace('import (\n', 'import (\n\t"encoding/binary"\n', 1)
for owner, perspective in (("cs", "protocol.PerspectiveClient"), ("h", "h.perspective")):
    original = f"{owner}.ourParams.Marshal({perspective})"
    if code.count(original) != 1:
        raise SystemExit(f"unexpected quic-go transport parameter call: {original}")
    code = code.replace(original, f"{owner}.interopVersionInformation({original})")
code += """
// The loopback fixture selects v2 before dialing. v2 requires the Version
// Information transport parameter even when a compatible switch isn't used.
func (h *cryptoSetup) interopVersionInformation(params []byte) []byte {
	if h.version == protocol.Version2 {
		params = append(params, 0x11, 8)
		params = binary.BigEndian.AppendUint32(params, uint32(h.version))
		return binary.BigEndian.AppendUint32(params, uint32(h.version))
	}
	return params
}
"""
source.chmod(0o644)
source.write_text(code)
