// File: src/eh.DockManager.Client/src/icons.tsx
import type { LucideIcon } from 'lucide-react';
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  ArrowUpRight,
  Ban,
  BarChart3,
  Bell,
  BookOpen,
  Bot,
  Box,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  CircleStop,
  Clipboard,
  Clock,
  CloudDownload,
  Command,
  Copy,
  Cpu,
  Crown,
  Database,
  Disc,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  File,
  FileKey2,
  FileSpreadsheet,
  Filter,
  Folder,
  Gauge,
  Globe,
  HardDrive,
  HelpCircle,
  Hexagon,
  History,
  Info,
  Key,
  KeyRound,
  Layers,
  LayoutDashboard,
  LayoutGrid,
  LifeBuoy,
  Lightbulb,
  Link2,
  Loader2,
  Lock,
  LockKeyhole,
  LogOut,
  MemoryStick,
  Menu,
  Monitor,
  Moon,
  MoreHorizontal,
  Network,
  Palette,
  PanelLeftClose,
  PanelLeftOpen,
  PanelTop,
  Pencil,
  Play,
  Plug,
  Plus,
  Power,
  RefreshCw,
  Rocket,
  GitBranch,
  Keyboard,
  LayoutTemplate,
  Pause,
  RotateCcw,
  RotateCw,
  Rows3,
  ScrollText,
  Search,
  Send,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Star,
  Sun,
  Terminal,
  Trash2,
  Unlock,
  Upload,
  User,
  Users,
  Vault,
  Wand2,
  Webhook,
  Wifi,
  X,
  XCircle,
  Zap
} from 'lucide-react';

export type IconName =
  | 'layoutGrid'
  | 'gauge'
  | 'layers'
  | 'box'
  | 'hexagon'
  | 'disc'
  | 'server'
  | 'users'
  | 'shield'
  | 'settings'
  | 'search'
  | 'command'
  | 'terminal'
  | 'externalLink'
  | 'info'
  | 'x'
  | 'chevronDown'
  | 'chevronRight'
  | 'chevronLeft'
  | 'refreshCw'
  | 'plus'
  | 'play'
  | 'stopCircle'
  | 'rotateCw'
  | 'trash'
  | 'pencil'
  | 'logOut'
  | 'check'
  | 'alertTriangle'
  | 'circleAlert'
  | 'circleCheck'
  | 'circleHelp'
  | 'cpu'
  | 'memoryStick'
  | 'clock'
  | 'network'
  | 'copy'
  | 'download'
  | 'lock'
  | 'key'
  | 'bell'
  | 'zap'
  | 'database'
  | 'filter'
  | 'menu'
  | 'moreHorizontal'
  | 'activity'
  | 'eye'
  | 'user'
  | 'sparkles'
  | 'power'
  | 'arrowUpRight'
  | 'arrowLeft'
  | 'folder'
  | 'file'
  | 'wifi'
  | 'plug'
  | 'link'
  | 'clipboard'
  | 'rocket'
  | 'shieldCheck'
  | 'globe'
  | 'hardDrive'
  | 'sliders'
  | 'layoutDashboard'
  | 'panels'
  | 'lifeBuoy'
  | 'crown'
  | 'bookOpen'
  | 'eyeOff'
  | 'palette'
  | 'webhook'
  | 'sun'
  | 'moon'
  | 'monitor'
  | 'bot'
  | 'history'
  | 'rotateCcw'
  | 'lightbulb'
  | 'panelLeftClose'
  | 'panelLeftOpen'
  | 'rows'
  | 'send'
  | 'keyRound'
  | 'xCircle'
  | 'fileSpreadsheet'
  | 'downloadCloud'
  | 'scrollText'
  | 'ban'
  | 'barChart'
  | 'vault'
  | 'lockKeyhole'
  | 'unlock'
  | 'fileKey'
  | 'shieldAlert'
  | 'wand'
  | 'upload'
  | 'loader'
  | 'star'
  | 'gitBranch'
  | 'keyboard'
  | 'pause'
  | 'template';

const ICONS: Record<IconName, LucideIcon> = {
  layoutGrid: LayoutGrid,
  gauge: Gauge,
  layers: Layers,
  box: Box,
  hexagon: Hexagon,
  disc: Disc,
  server: Server,
  users: Users,
  shield: Shield,
  settings: Settings,
  search: Search,
  command: Command,
  terminal: Terminal,
  externalLink: ExternalLink,
  info: Info,
  x: X,
  chevronDown: ChevronDown,
  chevronRight: ChevronRight,
  chevronLeft: ChevronLeft,
  refreshCw: RefreshCw,
  plus: Plus,
  play: Play,
  stopCircle: CircleStop,
  rotateCw: RotateCw,
  trash: Trash2,
  pencil: Pencil,
  logOut: LogOut,
  check: Check,
  alertTriangle: AlertTriangle,
  circleAlert: AlertCircle,
  circleCheck: CheckCircle2,
  circleHelp: HelpCircle,
  cpu: Cpu,
  memoryStick: MemoryStick,
  clock: Clock,
  network: Network,
  copy: Copy,
  download: Download,
  lock: Lock,
  key: Key,
  bell: Bell,
  zap: Zap,
  database: Database,
  filter: Filter,
  menu: Menu,
  moreHorizontal: MoreHorizontal,
  activity: Activity,
  eye: Eye,
  user: User,
  sparkles: Sparkles,
  power: Power,
  arrowUpRight: ArrowUpRight,
  arrowLeft: ArrowLeft,
  folder: Folder,
  file: File,
  wifi: Wifi,
  plug: Plug,
  link: Link2,
  clipboard: Clipboard,
  rocket: Rocket,
  shieldCheck: ShieldCheck,
  globe: Globe,
  hardDrive: HardDrive,
  sliders: SlidersHorizontal,
  layoutDashboard: LayoutDashboard,
  panels: PanelTop,
  lifeBuoy: LifeBuoy,
  crown: Crown,
  bookOpen: BookOpen,
  eyeOff: EyeOff,
  palette: Palette,
  webhook: Webhook,
  sun: Sun,
  moon: Moon,
  monitor: Monitor,
  bot: Bot,
  history: History,
  rotateCcw: RotateCcw,
  lightbulb: Lightbulb,
  panelLeftClose: PanelLeftClose,
  panelLeftOpen: PanelLeftOpen,
  rows: Rows3,
  send: Send,
  keyRound: KeyRound,
  xCircle: XCircle,
  fileSpreadsheet: FileSpreadsheet,
  downloadCloud: CloudDownload,
  scrollText: ScrollText,
  ban: Ban,
  barChart: BarChart3,
  vault: Vault,
  lockKeyhole: LockKeyhole,
  unlock: Unlock,
  fileKey: FileKey2,
  shieldAlert: ShieldAlert,
  wand: Wand2,
  upload: Upload,
  loader: Loader2,
  star: Star,
  gitBranch: GitBranch,
  keyboard: Keyboard,
  pause: Pause,
  template: LayoutTemplate
};

export function Icon({
  name,
  className = 'h-5 w-5',
  strokeWidth = 1.8
}: {
  name: IconName;
  className?: string;
  strokeWidth?: number;
}) {
  const Component = ICONS[name] ?? Info;
  return <Component className={className} strokeWidth={strokeWidth} aria-hidden="true" focusable="false" />;
}
