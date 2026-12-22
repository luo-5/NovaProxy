import type { ProtocolType, ProxyNode, TransportKind } from "../../lib/ipc";

export interface AddNodeModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: (node: ProxyNode) => void;
  editNode?: ProxyNode | null;
  existingNodes?: ProxyNode[];
}

export interface NodeFormState {
  // Core Node Fields
  name: string;
  protocol: ProtocolType;
  server: string;
  port: string;

  // Common Auth / Secret Fields
  password: string;
  username: string;

  // Shadowsocks / SSR
  ssMethod: string;
  ssPlugin: string;
  ssPluginOpts: string;
  ssrProtocol: string;
  ssrProtocolParam: string;
  ssrObfs: string;
  ssrObfsParam: string;

  // VMess / VLESS
  vmessAlterId: string;
  vmessSecurity: string;
  vlessFlow: string;

  // Hysteria v1 & v2
  hyProtocol: string;
  upMbps: string;
  downMbps: string;
  hyObfs: string;
  hyObfsPassword: string;
  hyPorts: string;
  hyHopInterval: string;
  hy2DisableMtuDiscovery: boolean;

  // TUIC
  tuicCongestion: string;
  tuicUdpMode: string;
  tuicZeroRtt: boolean;

  // WireGuard / AmneziaWG / MASQUE
  wgPublicKey: string;
  wgPresharedKey: string;
  wgLocalAddress: string;
  wgMtu: string;
  awgJc: string;
  awgJmin: string;
  awgJmax: string;
  awgS1: string;
  awgS2: string;
  awgH1: string;
  awgH2: string;
  awgH3: string;
  awgH4: string;
  masqueCongestion: string;

  // AnyTLS / ShadowTLS / Naive / Snell / Mieru / SSH
  anytlsCheckInterval: string;
  anytlsTimeout: string;
  anytlsMinIdle: string;
  shadowtlsVersion: string;
  shadowtlsInnerProto: string;
  shadowtlsInnerMethod: string;
  shadowtlsInnerPass: string;
  naiveQuic: boolean;
  snellVersion: string;
  snellObfsMode: string;
  snellObfsHost: string;
  mieruTransport: string;
  mieruPortRange: string;
  mieruMux: string;
  sshPrivateKey: string;
  sshPassphrase: string;

  // TrustTunnel / Tailscale / Tor / Sudoku
  trustQuic: boolean;
  trustHealthCheck: boolean;
  tsControlUrl: string;
  tsExitNode: string;
  tsEphemeral: boolean;
  tsAcceptRoutes: boolean;
  torExecPath: string;
  torExtraArgs: string;
  sudokuAead: string;
  sudokuPadMin: string;
  sudokuPadMax: string;
  sudokuTableType: string;

  // Advanced: TLS / REALITY / Fragment
  enableTls: boolean;
  sni: string;
  tlsFingerprint: string;
  tlsInsecure: boolean;
  tlsFragment: boolean;
  realityPubKey: string;
  realityShortId: string;
  realitySupportPq: boolean;
  ipv4OnlyEgress: boolean;

  // Advanced: Transport
  transportType: "none" | TransportKind;
  transHost: string;
  transPath: string;
  transServiceName: string;
  xhttpMode: string;
  mkcpSeed: string;
  mkcpHeader: string;

  // Advanced: Multiplex & Chain
  muxEnabled: boolean;
  muxProtocol: string;
  muxPadding: boolean;
  dialerProxy: string;
}

export type NodeFormFieldSetter = <K extends keyof NodeFormState>(
  key: K,
  value: NodeFormState[K]
) => void;
