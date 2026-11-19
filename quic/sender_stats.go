package quic

// SenderStats reports optional send diagnostics. Limited times cover the
// confirmed, active connection. Each interval uses the reason observed at
// the last Send call with output space. App-limited means no stream data or
// retransmission was queued. Control frames can still be sent in that state.
type SenderStats struct {
	CwndLimitedNS           Time   `json:"cwnd_limited_ns"`
	PacerLimitedNS          Time   `json:"pacer_limited_ns"`
	FlowControlLimitedNS    Time   `json:"flow_control_limited_ns"`
	AppLimitedNS            Time   `json:"app_limited_ns"`
	PacketTrackingLimitedNS Time   `json:"packet_tracking_limited_ns"`
	PeakCwnd                int    `json:"peak_cwnd_bytes"`
	PeakBytesInFlight       int    `json:"peak_bytes_in_flight"`
	PeakRetransmissionQueue int    `json:"peak_retransmission_queue"`
	SmoothedRTTNS           Time   `json:"smoothed_rtt_ns"`
	PacketsLost             uint64 `json:"packets_lost"` // Excludes PMTU probes.
	TimeThresholdLosses     uint64 `json:"time_threshold_losses"`
	// MaxReorderingDistance is the largest packet-number gap seen when
	// acknowledging a packet that had been declared lost.
	MaxReorderingDistance uint64 `json:"max_reordering_distance"`
	// m-quic currently does not generate the two advisory BLOCKED frames.
	DataBlockedSent           uint64 `json:"data_blocked_sent"`
	StreamDataBlockedSent     uint64 `json:"stream_data_blocked_sent"`
	DataBlockedReceived       uint64 `json:"data_blocked_received"`
	StreamDataBlockedReceived uint64 `json:"stream_data_blocked_received"`
}

type sendLimit uint8

const (
	sendReady sendLimit = iota
	sendCwndLimited
	sendPacerLimited
	sendFlowControlLimited
	sendAppLimited
	sendPacketTrackingLimited
)

type senderStats struct {
	SenderStats
	limited [sendPacketTrackingLimited + 1]Time
	reason  sendLimit
}

// SenderStats returns a snapshot when Config.EnableSenderStats is set.
func (c *Conn) SenderStats() (SenderStats, bool) {
	s := c.senderStats
	if s == nil {
		return SenderStats{}, false
	}
	out := s.SenderStats
	out.CwndLimitedNS = s.limited[sendCwndLimited]
	out.PacerLimitedNS = s.limited[sendPacerLimited]
	out.FlowControlLimitedNS = s.limited[sendFlowControlLimited]
	out.AppLimitedNS = s.limited[sendAppLimited]
	out.PacketTrackingLimitedNS = s.limited[sendPacketTrackingLimited]
	out.SmoothedRTTNS = c.srtt
	return out, true
}

func (c *Conn) senderLimit(payload int) sendLimit {
	s := &c.spaces[2]
	if s.retries == 0 {
		reason := sendAppLimited
		sendable := false
		for i := range c.streams {
			t := &c.streams[i]
			if !t.opened || t.finSent || t.sendReset != resetNone || t.sent == t.write && !t.finish {
				continue
			}
			if (!c.server && t.id/4 >= c.peerBidi) ||
				t.sent < t.write && (c.dataSent >= c.peerData || t.sent >= max(c.peerStream, t.peerLimit)) {
				reason = sendFlowControlLimited
				continue
			}
			sendable = true
			break
		}
		if !sendable {
			return reason
		}
	}
	switch {
	case c.inFlight+payload > c.cwnd:
		return sendCwndLimited
	case s.active >= len(s.sent)-2:
		return sendPacketTrackingLimited
	case c.pacingLimit >= 0 && c.inFlight+payload > c.pacingLimit:
		return sendPacerLimited
	default:
		return sendReady
	}
}
