"""Passive scan: sniff beacons/probe-responses while channel hopping."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import TypeGuard

from scapy.config import conf
from scapy.sendrecv import sendp

from ..crack.convert import to_22000
from ..eapol.frame import eapol_key_info, is_eapol
from ..eapol.pmkid import extract_pmkid
from ..frames.craft import craft_probe_req
from ..frames.dissect import (
    Frame,
    channel_of,
    dissect,
    is_beacon_or_probe_resp,
    ssid_of,
    walk_ies,
)
from ..radio import (
    ALL_CHANNELS,
    CHANNELS_5GHZ,
    CHANNELS_24GHZ,
    ChannelHopper,
    RadioError,
    random_locally_administered_mac,
)
from ..secure import owe_transition_info, security_profile, wps_profile

BROADCAST = "ff:ff:ff:ff:ff:ff"

# Locally administered / reserved group addresses that show up as a source
# or destination MAC on real captures but are never an associated station.
# 2026-09-25: live scan reported a "client" of 01:80:c2:00:00:00 on two
# NETGEAR APs. That is the reserved WPS/P2P group address (IEEE 802.1 /
# Wi-Fi Protected Setup), which APs emit in their own management and WPS
# frames -- counting it as a client made the GUI and CLI report a device
# that does not exist, and gave deauth/PINCEK target selection nothing
# real to aim at.
RESERVED_CLIENT_MACS = frozenset({
    "01:80:c2:00:00:00",  # WPS / P2P group address
    "00:00:00:00:00:00",
})


def _is_real_client(addr: str | None, bssid: str | None, own_mac: str | None) -> TypeGuard[str]:
    """True when addr can plausibly be a station associated to bssid.

    Returns a TypeGuard so callers get the non-None narrowing they need to
    index ap.clients (a set[str]) and ap.client_signal (a dict[str, int])
    without a redundant assert.
    """
    if not addr or addr == BROADCAST:
        return False
    lowered = addr.lower()
    # Group (I/G) bit: every 802.11 group address -- IPv6 33:33:*, mDNS/
    # SSDP 01:00:5e:*, STP, the WPS/P2P address below -- is a multicast
    # target, never an associated station. Without this, an AP relaying
    # multicast gained phantom "clients" and targeted deauth aimed at one
    # silently disassociated nobody.
    try:
        if int(lowered.split(":", 1)[0], 16) & 1:
            return False
    except ValueError:
        return False  # not a MAC at all
    if lowered in RESERVED_CLIENT_MACS or lowered.startswith("01:80:c2:"):
        return False
    if bssid and lowered == bssid.lower():
        return False
    return not (own_mac and lowered == own_mac.lower())

# Band-name -> channel-subset mapping. Native replacement for the vendored
# airodump-ng engine's --band bg/a/abg flag, kept as the same three
# GUI-facing labels ("2.4GHz" / "5GHz" / "Both") so callers don't change.
BAND_CHANNELS = {
    "2.4GHz": CHANNELS_24GHZ,
    "5GHz": CHANNELS_5GHZ,
    "Both": ALL_CHANNELS,
}


def channels_for_band(band: str) -> list[int]:
    """Return the channel list for a band label, defaulting to ALL_CHANNELS
    for 'Both' or any unrecognized value (matches the old --band abg default)."""
    return list(BAND_CHANNELS.get(band, ALL_CHANNELS))


def parse_channel_range(spec: str) -> list[int]:
    """Parse a comma-separated channel spec with optional ranges, e.g.
    "1,6,11" or "1,3-7,11" -- same syntax as airodump-ng's -c/--channel.
    Raises ValueError on malformed input. Order is preserved as given,
    duplicates are dropped."""
    seen: dict[int, None] = {}
    for token in spec.split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            start_s, _, end_s = token.partition("-")
            start, end = int(start_s), int(end_s)
            if start > end:
                raise ValueError(f"invalid channel range {token!r}: start > end")
            for ch in range(start, end + 1):
                seen[ch] = None
        else:
            seen[int(token)] = None
    if not seen:
        raise ValueError(f"no channels parsed from {spec!r}")
    return list(seen)


@dataclass(slots=True)
class AccessPoint:
    """A discovered access point."""

    bssid: str
    ssid: str | None = None
    channel: int | None = None
    security: str | None = None  # open | WEP | WPA | WPA2 | WPA3 | transition
    pairwise_cipher: str | None = None  # CCMP | TKIP | unknown when RSN exposes it
    pmf: str | None = None  # none | capable | required | unknown
    wps: str | None = None  # enabled | locked | None (no WPS IE seen)
    wps_manufacturer: str | None = None
    wps_model_name: str | None = None
    wps_model_number: str | None = None
    wps_device_name: str | None = None
    owe_transition_bssid: str | None = None  # paired open BSS, from the OWE Transition Mode IE
    owe_transition_ssid: str | None = None
    signal: int | None = None  # best (strongest) dBm seen from RadioTap
    last_signal: int | None = None  # most recent dBm reading (NOT a running max -- for live time-series display)
    beacon_count: int = 0  # number of beacon frames seen (not probe responses)
    first_seen: float | None = None  # time.time() of first frame seen for this bssid
    last_seen: float | None = None  # time.time() of most recent frame seen for this bssid
    manufacturer: str | None = None  # OUI vendor name resolved from the BSSID
    rx_quality: int = 0  # 0-100, fraction of the AP's own beacon sequence numbers we didn't miss
    pmkid: str | None = None  # 22000-format line, opportunistically sniffed from ambient EAPOL M1 traffic
    clients: set[str] = field(default_factory=set)
    client_signal: dict[str, int] = field(default_factory=dict)  # best dBm seen per client MAC
    _last_seq: int | None = field(default=None, repr=False, compare=False)
    _fcapt: int = field(default=0, repr=False, compare=False)
    _fmiss: int = field(default=0, repr=False, compare=False)


@dataclass
class ScanResult:
    """Accumulated deduplicated scan results."""

    aps: dict[str, AccessPoint] = field(default_factory=dict)


def _update_rx_quality(ap: AccessPoint, frame: Frame) -> None:
    """Track the AP's beacon/probe-response sequence numbers to derive
    rx_quality: what fraction of its frames we actually captured, adapted
    from airodump-ng's update_rx_quality() (dump_add_packet()'s seq-gap
    accounting). A gap in the 802.11 SC sequence counter means a frame
    was sent but missed (e.g. we were hopped to another channel) --
    cumulative fcapt/fmiss across the AP's lifetime, not airodump-ng's
    periodic reset-and-recompute window, since this scanner has no
    separate periodic-tick callback to drive that reset from."""
    seq = frame.sequence_control >> 4
    if ap._last_seq is not None:
        missed = (seq - ap._last_seq - 1) % 4096
        if 0 < missed < 1000:  # same sanity bound as airodump-ng -- reject wraparound noise
            ap._fmiss += missed
    ap._fcapt += 1
    ap._last_seq = seq
    total = ap._fcapt + ap._fmiss
    ap.rx_quality = min(100, int(100 * ap._fcapt / total)) if total else 0


def process_packet(
    raw: bytes, result: ScanResult, own_mac: str | None = None, frame: Frame | None = None,
) -> Frame | None:
    """Update result with AP and client info from one sniffed frame
    (RadioTap header onward, as captured off the wire).

    own_mac (optional): the scanning/attacking adapter's own MAC, excluded
    from client detection -- without it, our own auth/deauth/assoc frames
    sent at the target during an attack get misread as a real client of
    that AP (confirmed live, 2026-08-28: our randomized monitor MAC showed
    up in a target's Clients list after running PMKID/deauth against it)."""
    if frame is None:
        frame = dissect(raw)
    if frame is None:
        return None
    if is_beacon_or_probe_resp(frame):
        bssid = frame.addr3
        if not bssid:
            return frame
        now = time.time()
        is_new = bssid not in result.aps
        ap = result.aps.setdefault(bssid, AccessPoint(bssid=bssid))
        if is_new:
            ap.first_seen = now
            try:
                manuf = conf.manufdb._get_manuf(bssid)
            except Exception:  # noqa: BLE001 - private scapy API; a lookup failure must not break scanning
                manuf = None
            if manuf and manuf.lower() != bssid.lower():
                ap.manufacturer = manuf
        ap.last_seen = now
        if frame.subtype == 8:  # beacon, not probe response
            ap.beacon_count += 1
        _update_rx_quality(ap, frame)
        ies = list(walk_ies(frame.body[12:]))
        ssid = ssid_of(frame, ies)
        if ssid:
            ap.ssid = ssid
        ch = channel_of(frame, ies)
        if ch:
            ap.channel = ch
        profile = security_profile(frame, ies)
        # Never let a transient "open" reading downgrade an AP already
        # known to be secured — real captures include malformed/partial
        # frames (weak signal, RF noise) where security_profile() can't
        # find the RSN/WPA IE it's really carrying. Same merge-if-better
        # idea as ssid/channel above, just inverted (open is the "no
        # info" case here, not None).
        if profile["security"] != "open" or ap.security is None:
            ap.security = profile["security"]
            ap.pmf = profile["pmf"]
        if profile.get("pairwise_cipher"):
            ap.pairwise_cipher = profile["pairwise_cipher"]
        if ap.security == "OWE":
            owe = owe_transition_info(frame)
            if owe is not None:
                ap.owe_transition_bssid = owe["bssid"]
                ap.owe_transition_ssid = owe["ssid"]
        wps = wps_profile(frame)
        if wps is not None:
            ap.wps = wps["state"]  # AP self-reports current lock state each beacon; always take the latest
            for key in ("manufacturer", "model_name", "model_number", "device_name"):
                if wps.get(key):
                    setattr(ap, f"wps_{key}", wps[key])
        if frame.signal_dbm is not None:
            ap.last_signal = frame.signal_dbm  # always the latest reading, unlike signal's running max
            if ap.signal is None or frame.signal_dbm > ap.signal:
                ap.signal = frame.signal_dbm
        return frame
    # Attribute client addresses to their AP. The BSSID's address slot
    # depends on the DS bits (IEEE 802.11 addr roles) -- addr3 is the
    # BSSID only when ToDS=FromDS=0:
    #   to_DS   -> addr1=BSSID, addr2=SA (the client), addr3=DA (remote)
    #   from_DS -> addr2=BSSID, addr1=DA (the client), addr3=SA (remote)
    # Single-DS frames used to take addr3 as the BSSID unconditionally, so
    # on bridged/enterprise networks (AP is a pure L2 bridge, gateway
    # elsewhere) addr3 held the remote wired host's MAC -- never in
    # result.aps -- and the actual client was never recorded.
    frame_bssid: str | None = frame.addr3
    client_candidates: tuple[str | None, ...] = (frame.addr1, frame.addr2)
    if frame.to_ds and frame.from_ds:
        # 4-address WDS/bridge frame: addr1/addr2 are the two bridge
        # radios themselves (RA/TA), not a BSSID-vs-client pair -- the
        # frame's actual original station addresses are addr3 (DA) and
        # addr4 (SA). If either bridge radio is a BSSID we already know
        # about, attribute the ORIGINAL SOURCE (addr4) as a client seen
        # relayed through it, instead of misreading the other bridge
        # radio's own MAC as a "client".
        frame_bssid = frame.addr1 if frame.addr1 in result.aps else frame.addr2 if frame.addr2 in result.aps else None
        client_candidates = (frame.addr4,) if frame.addr4 else ()
    elif frame.to_ds:
        frame_bssid = frame.addr1
        client_candidates = (frame.addr2,)
    elif frame.from_ds:
        frame_bssid = frame.addr2
        client_candidates = (frame.addr1,)
    if frame_bssid and frame_bssid in result.aps:
        ap = result.aps[frame_bssid]
        dbm = frame.signal_dbm
        for addr in client_candidates:
            if _is_real_client(addr, frame_bssid, own_mac):
                ap.clients.add(addr)
                if dbm is not None and (addr not in ap.client_signal or dbm > ap.client_signal[addr]):
                    ap.client_signal[addr] = dbm
        # Opportunistic passive PMKID capture: airodump-ng extracts a PMKID
        # from ANY observed EAPOL Message 1, not just frames triggered by
        # our own active association (that's attacks/pmkid.py's job). A
        # client naturally reconnecting to this AP during a routine scan
        # is a "free" capture we were previously just discarding.
        if ap.pmkid is None and is_eapol(frame):
            info = eapol_key_info(frame)
            if info is not None and info[1] and not info[0]:  # M1: ack set, mic not set
                found = extract_pmkid(frame.raw)
                if found:
                    client = frame.addr1 if frame.addr2 == frame_bssid else frame.addr2
                    ap.pmkid = to_22000(found, frame_bssid, client, ap.ssid)
    return frame


#: Default BPF filter for RawFrameSniffer -- kernel-level filtering (via
#: L2listen's libpcap filter compile) instead of handing every control
#: frame (RTS/CTS/ACK, the majority of frames on a busy channel) to
#: userspace just to have dissect()/process_packet() throw them away.
#: Keeps beacon/probe-response management frames (AP discovery) and all
#: data frames (client traffic, EAPOL) -- everything process_packet()
#: actually looks at; drops the rest (auth/deauth/assoc management,
#: control frames).
DEFAULT_SCAN_BPF_FILTER = "type mgt subtype beacon or type mgt subtype probe-resp or type data"


class RawFrameSniffer:
    """Continuous raw-bytes capture loop -- the dpkt-swap replacement for
    scapy's AsyncSniffer in the scan hot path. Opens a raw AF_PACKET
    socket via scapy's own L2listen() (socket setup/promisc/bind
    machinery is unrelated to the per-packet dissection cost this swap
    targets, so it stays) but calls recv_raw() instead of recv() --
    recv_raw() returns raw bytes without scapy dissecting them into a
    Packet object, letting prn() hand them to dissect() instead.

    bpf_filter (optional): passed straight to L2listen()'s own `filter`
    kwarg -- see DEFAULT_SCAN_BPF_FILTER, which scan() uses by default.
    None (the constructor's own default) disables filtering entirely,
    matching this class's pre-filter behavior for any other caller.

    Deliberately mirrors just the AsyncSniffer surface callers already
    depend on (start()/stop()/.thread.is_alive()/.exception) so the
    self-healing check wired into the GUI's scan loop (app.py
    _start_scan, radio.check_and_heal()) keeps working unchanged.
    """

    def __init__(self, iface: str, prn, bpf_filter: str | None = None):
        self.iface = iface
        self.prn = prn
        self.bpf_filter = bpf_filter
        self.exception: Exception | None = None
        self.thread: threading.Thread | None = None
        self._stop_event = threading.Event()

    def start(self) -> None:
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        sock = None
        try:
            sock = conf.L2listen(iface=self.iface, filter=self.bpf_filter)
            sock.ins.settimeout(0.5)  # periodic wake-up so stop() is noticed promptly even with no traffic
            while not self._stop_event.is_set():
                try:
                    _cls, raw, _ts = sock.recv_raw()
                except TimeoutError:
                    continue
                if raw:
                    self.prn(raw)
        except Exception as exc:  # noqa: BLE001 - surfaced via .exception, same contract as AsyncSniffer
            self.exception = exc
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:  # noqa: BLE001, S110 - close can race with teardown
                    pass

    def stop(self) -> None:
        self._stop_event.set()


def _freq_to_channel(freq: int) -> int | None:
    """Map an 802.11 centre frequency (MHz) to its channel number."""
    if freq == 2484:
        return 14
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if 5180 <= freq <= 5885:
        return (freq - 5000) // 5
    if 5955 <= freq <= 7115:
        return (freq - 5950) // 5
    return None


def _split_bss_blocks(output: str) -> list[list[str]]:
    """Split ``iw dev <iface> scan`` output into per-BSS line blocks."""
    blocks: list[list[str]] = []
    current: list[str] = []
    for line in output.splitlines():
        if line.startswith("BSS "):
            if current:
                blocks.append(current)
            current = [line]
        elif current:
            current.append(line)
    if current:
        blocks.append(current)
    return blocks


def _parse_iw_scan_block(block: list[str]) -> AccessPoint | None:
    """Parse one iw BSS block into an AccessPoint, or None if its BSSID is invalid."""
    first = block[0]
    bssid = first.split()[1].split("(")[0].strip().lower()
    if not bssid or ":" not in bssid:
        return None

    freq = None
    signal = None
    ssid: str | None = None
    channel = None
    has_rsn = False
    has_wpa = False
    has_privacy = False

    for line in block:
        s = line.strip()
        if s.startswith("freq:"):
            try:
                freq = int(float(s.split(":", 1)[1].strip()))
            except ValueError:
                freq = None
        elif s.startswith("signal:"):
            try:
                signal = int(float(s.split(":", 1)[1].split()[0]))
            except (ValueError, IndexError):
                signal = None
        elif s.startswith("SSID:"):
            val = s.split(":", 1)[1].strip()
            if val and "\\x" not in val:
                ssid = val
            else:
                ssid = None
        elif s.startswith("DS Parameter set:"):
            try:
                channel = int(s.split(":", 1)[1].strip().split()[0])
            except (ValueError, IndexError):
                channel = None
        elif s.startswith("capability:"):
            if "Privacy" in s:
                has_privacy = True
        elif s.startswith("RSN:"):
            has_rsn = True
        elif s.startswith("WPA:"):
            has_wpa = True

    if channel is None and freq is not None:
        channel = _freq_to_channel(freq)

    if has_rsn:
        security = "WPA2"
    elif has_wpa:
        security = "WPA"
    elif has_privacy:
        security = "WEP"
    else:
        security = "open"

    return AccessPoint(
        bssid=bssid,
        ssid=ssid,
        channel=channel,
        security=security,
        signal=signal,
        beacon_count=1,
        first_seen=time.time(),
        last_seen=time.time(),
    )


def scan_managed(iface: str) -> ScanResult:
    """Discover APs using the kernel managed-mode scan (``iw dev <iface> scan``).

    Works while the interface is associated (no monitor mode required) and
    is typically more thorough than the passive monitor-mode sniffer: the
    kernel hops channels internally and collects beacons/probe responses
    from every AP in range. Trade-off: no passive PMKID sniffing and no
    client tracking -- use the monitor-mode ``scan()`` for those.

    Returns the same ``ScanResult`` shape as ``scan()`` so callers are
    interchangeable.
    """
    import subprocess

    result = ScanResult()
    try:
        proc = subprocess.run(
            ["iw", "dev", iface, "scan"],
            capture_output=True, text=True, timeout=60, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return result
    output = proc.stdout or ""

    for block in _split_bss_blocks(output):
        ap = _parse_iw_scan_block(block)
        if ap is not None:
            result.aps[ap.bssid] = ap
    return result


def scan(
    iface: str,
    duration: float = 10.0,
    channels: list[int] | None = None,
    active_probe_interval: float | None = None,
) -> ScanResult:
    """Passively scan iface for duration seconds, hopping channels.

    active_probe_interval (optional): if set, broadcast a wildcard probe
    request (empty SSID, random source MAC) roughly every N seconds --
    ported from airodump-ng's --active-scan-sim (-x). Provokes faster AP
    responses and can reveal hidden SSIDs sooner than waiting passively
    for a client to probe first. Off by default since it's active
    (transmits), unlike the rest of this function.

    Keeps ONE capture socket open for the whole scan instead of opening
    a fresh sniff() per channel hop. The old per-hop sniff() approach
    opened/closed a raw socket on every single hop (~every dwell
    period), which on mt76x0u drops the adapter out of promiscuous mode
    and back in on each call (confirmed live via dmesg — "entered/left
    promiscuous mode" firing in lockstep with the dwell timer). Each of
    those USB control-transfer round trips eats into the listening
    window, so a real chunk of every dwell period was spent on socket
    teardown/setup rather than actually receiving frames — beacons
    arriving during that gap were simply missed. rtw88_8814au doesn't
    show the same symptom, which is why this only showed up as "wlan1
    barely sees anything" and not on wlan0 despite identical channel
    hopping logic."""
    result = ScanResult()
    hopper = ChannelHopper(iface=iface, channels=channels or list(ALL_CHANNELS))
    sniffer = RawFrameSniffer(
        iface=iface,
        prn=lambda raw: process_packet(raw, result),
        bpf_filter=DEFAULT_SCAN_BPF_FILTER,
    )
    sniffer.start()
    try:
        deadline = time.monotonic() + duration
        probe_interval: float = active_probe_interval or 0.0
        next_probe = time.monotonic() + probe_interval if probe_interval else None
        while time.monotonic() < deadline:
            if sniffer.exception is not None:
                break  # socket died mid-scan -- stop hopping uselessly
            hopper.hop()
            if next_probe is not None and time.monotonic() >= next_probe:
                probe = craft_probe_req(BROADCAST, random_locally_administered_mac())
                sendp(probe, iface=iface, verbose=False)
                next_probe = time.monotonic() + probe_interval
    finally:
        sniffer.stop()
        # Join before handing `result` to the caller: after stop() the
        # capture thread can still run one more prn() pass (bounded by the
        # 0.5s socket timeout), and a late insert racing the caller's
        # iteration raises "dictionary changed size during iteration".
        if sniffer.thread is not None:
            sniffer.thread.join(timeout=2.0)
    if sniffer.exception is not None:
        # A dead/never-opened raw socket yields an empty or partial result
        # that looks exactly like "no APs here" -- and the CLI's follow-up
        # diagnosis ("is the iface in monitor mode?") is plain wrong. The
        # GUI restarts its own sniffer on this; the CLI path must not
        # silently under-report.
        raise RadioError(f"scan capture failed: {sniffer.exception}")
    return result
