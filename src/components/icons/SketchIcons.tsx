import type React from "react";

export type SketchIconProps = React.SVGProps<SVGSVGElement> & {
  size?: number | string;
  strokeWidth?: number | string;
};

export type LucideIcon = React.FC<SketchIconProps>;

const createSketchIcon = (name: string, paths: string[]): LucideIcon => {
  const SketchIcon: LucideIcon = ({
    size = 24,
    strokeWidth = 1.4,
    color,
    className,
    style,
    role,
    "aria-label": ariaLabel,
    "aria-hidden": ariaHidden,
    ...props
  }) => (
    <svg
      {...props}
      xmlns="http://www.w3.org/2000/svg"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="square"
      strokeLinejoin="miter"
      color={color}
      className={className}
      style={style}
      role={role}
      aria-label={ariaLabel}
      aria-hidden={
        ariaHidden ??
        (ariaLabel != null || props["aria-labelledby"] != null || role === "img"
          ? undefined
          : true)
      }
    >
      {paths.map((d) => (
        <path key={d} d={d} />
      ))}
    </svg>
  );

  SketchIcon.displayName = name;
  return SketchIcon;
};

export const Activity = createSketchIcon("Activity", [
  "M2 12H7L10 4L14 20L17 12H22",
]);

export const AlertCircle = createSketchIcon("AlertCircle", [
  "M12 3A9 9 0 0 1 12 21A9 9 0 0 1 12 3Z",
  "M12 7V13",
  "M12 17H12.01",
]);

export const AlertTriangle = createSketchIcon("AlertTriangle", [
  "M12 3L22 20H2Z",
  "M12 8V13",
  "M12 17H12.01",
]);

export const ArrowDown = createSketchIcon("ArrowDown", [
  "M12 3V21",
  "M5 14L12 21L19 14",
]);

export const ArrowDownCircle = createSketchIcon("ArrowDownCircle", [
  "M12 3A9 9 0 0 1 12 21A9 9 0 0 1 12 3Z",
  "M12 7V17",
  "M8 13L12 17L16 13",
]);

export const ArrowLeftRight = createSketchIcon("ArrowLeftRight", [
  "M3 7H21",
  "M17 3L21 7L17 11",
  "M21 17H3",
  "M7 13L3 17L7 21",
]);

export const ArrowUp = createSketchIcon("ArrowUp", [
  "M12 21V3",
  "M5 10L12 3L19 10",
]);

export const ArrowUpDown = createSketchIcon("ArrowUpDown", [
  "M7 21V3",
  "M3 7L7 3L11 7",
  "M17 3V21",
  "M13 17L17 21L21 17",
]);

export const Calendar = createSketchIcon("Calendar", [
  "M4 5H20V21H4Z",
  "M8 3V7M16 3V7",
  "M4 10H20",
]);

export const Check = createSketchIcon("Check", [
  "M4 12L9 17L20 6",
]);

export const CheckCircle2 = createSketchIcon("CheckCircle2", [
  "M12 3A9 9 0 0 1 12 21A9 9 0 0 1 12 3Z",
  "M7 12L10 15L17 8",
]);

export const CheckSquare = createSketchIcon("CheckSquare", [
  "M21 12V21H3V3H16",
  "M7 12L10 15L21 4",
]);

export const ChevronDown = createSketchIcon("ChevronDown", [
  "M5 9L12 16L19 9",
]);

export const ChevronRight = createSketchIcon("ChevronRight", [
  "M9 5L16 12L9 19",
]);

export const ChevronUp = createSketchIcon("ChevronUp", [
  "M5 15L12 8L19 15",
]);

export const Clipboard = createSketchIcon("Clipboard", [
  "M9 5H4V22H20V5H15",
  "M9 2H15V7H9Z",
  "M8 12H16M8 16H16",
]);

export const Code2 = createSketchIcon("Code2", [
  "M8 6L2 12L8 18",
  "M16 6L22 12L16 18",
]);

export const Copy = createSketchIcon("Copy", [
  "M8 8H22V22H8Z",
  "M16 8V2H2V16H8",
]);

export const Crosshair = createSketchIcon("Crosshair", [
  "M12 4A8 8 0 0 1 12 20A8 8 0 0 1 12 4Z",
  "M12 2V6M12 18V22M2 12H6M18 12H22",
]);

export const Cpu = createSketchIcon("Cpu", [
  "M5 5H19V19H5Z",
  "M9 9H15V15H9Z",
  "M9 2V5M15 2V5M9 19V22M15 19V22M2 9H5M2 15H5M19 9H22M19 15H22",
]);

export const Database = createSketchIcon("Database", [
  "M3 6A9 3 0 0 1 21 6A9 3 0 0 1 3 6Z",
  "M3 6V18A9 3 0 0 0 21 18V6",
  "M3 12A9 3 0 0 0 21 12",
]);

export const Download = createSketchIcon("Download", [
  "M12 3V15",
  "M7 10L12 15L17 10",
  "M3 15V21H21V15",
]);

export const ExternalLink = createSketchIcon("ExternalLink", [
  "M14 3H21V10",
  "M21 3L11 13",
  "M18 13V21H3V6H11",
]);

export const Eye = createSketchIcon("Eye", [
  "M2 12C5 7 8 5 12 5C16 5 19 7 22 12C19 17 16 19 12 19C8 19 5 17 2 12Z",
  "M12 9A3 3 0 0 1 12 15A3 3 0 0 1 12 9Z",
]);

export const FileText = createSketchIcon("FileText", [
  "M14 2H4V22H20V8L14 2Z",
  "M14 2V8H20",
  "M8 13H16M8 17H16",
]);

export const FileUp = createSketchIcon("FileUp", [
  "M14 2H4V22H20V8L14 2Z",
  "M14 2V8H20",
  "M12 19V12",
  "M9 15L12 12L15 15",
]);

export const FolderOpen = createSketchIcon("FolderOpen", [
  "M3 10V4H9L11 6H20V10",
  "M3 20L5 10H22L19 20Z",
]);

export const Globe = createSketchIcon("Globe", [
  "M12 3A9 9 0 0 1 12 21A9 9 0 0 1 12 3Z",
  "M12 3A4 9 0 0 1 12 21A4 9 0 0 1 12 3Z",
  "M3 12H21",
]);

export const GripVertical = createSketchIcon("GripVertical", [
  "M9 6H9.01",
  "M9 12H9.01",
  "M9 18H9.01",
  "M15 6H15.01",
  "M15 12H15.01",
  "M15 18H15.01",
]);

export const HardDrive = createSketchIcon("HardDrive", [
  "M3 10L6 4H18L21 10",
  "M2 10H22V20H2Z",
  "M2 15H22",
  "M6 18H6.01M18 18H18.01",
]);

export const Image = createSketchIcon("Image", [
  "M3 3H21V21H3Z",
  "M3 17L9 11L14 16L17 13L21 17",
  "M16 6A2 2 0 0 1 16 10A2 2 0 0 1 16 6Z",
]);

export const Info = createSketchIcon("Info", [
  "M12 3A9 9 0 0 1 12 21A9 9 0 0 1 12 3Z",
  "M12 7H12.01",
  "M12 11V17",
]);

export const Keyboard = createSketchIcon("Keyboard", [
  "M2 6H22V18H2Z",
  "M6 10H6.01M10 10H10.01M14 10H14.01M18 10H18.01",
  "M7 14H17",
]);

export const Layers = createSketchIcon("Layers", [
  "M12 2L22 8L12 14L2 8Z",
  "M2 12L12 18L22 12",
  "M2 16L12 22L22 16",
]);

export const LayoutDashboard = createSketchIcon("LayoutDashboard", [
  "M3 3H10V12H3Z",
  "M14 3H21V10H14Z",
  "M14 14H21V21H14Z",
  "M3 16H10V21H3Z",
]);

export const Link2 = createSketchIcon("Link2", [
  "M9 7H7A5 5 0 0 0 7 17H9",
  "M15 7H17A5 5 0 0 1 17 17H15",
  "M8 12H16",
]);

export const Loader2 = createSketchIcon("Loader2", [
  "M12 2V4M12 20V22M4.93 4.93L6.34 6.34M17.66 17.66L19.07 19.07",
  "M2 12H4M20 12H22M4.93 19.07L6.34 17.66M17.66 6.34L19.07 4.93",
]);

export const Menu = createSketchIcon("Menu", [
  "M4 6H20",
  "M4 12H20",
  "M4 18H20",
]);

export const Moon = createSketchIcon("Moon", [
  "M12 3A9 9 0 1 0 18.364 18.364A9 9 0 0 1 12 3Z",
]);

export const MoreVertical = createSketchIcon("MoreVertical", [
  "M12 5H12.01",
  "M12 12H12.01",
  "M12 19H12.01",
]);

export const Network = createSketchIcon("Network", [
  "M9 3H15V9H9Z",
  "M3 15H9V21H3Z",
  "M15 15H21V21H15Z",
  "M12 9V12M6 15V12H18V15",
]);

export const Pause = createSketchIcon("Pause", [
  "M6 5H10V19H6Z",
  "M14 5H18V19H14Z",
]);

export const Pencil = createSketchIcon("Pencil", [
  "M4 20L4 16L16 4L20 8L8 20Z",
  "M4 16L8 20",
  "M14 6L18 10",
]);

export const Play = createSketchIcon("Play", [
  "M6 3L21 12L6 21Z",
]);

export const Plus = createSketchIcon("Plus", [
  "M12 4V20",
  "M4 12H20",
]);

export const Power = createSketchIcon("Power", [
  "M18.364 5.636A9 9 0 1 1 5.636 5.636",
  "M12 2V12",
]);

export const QrCode = createSketchIcon("QrCode", [
  "M3 3H10V10H3Z",
  "M14 3H21V10H14Z",
  "M3 14H10V21H3Z",
  "M14 14H17V17H14ZM20 14V17M14 20H17M20 20H21",
]);

export const Radio = createSketchIcon("Radio", [
  "M12 10A2 2 0 0 1 12 14A2 2 0 0 1 12 10Z",
  "M8.464 8.464A5 5 0 0 0 8.464 15.536",
  "M15.536 8.464A5 5 0 0 1 15.536 15.536",
  "M5.636 5.636A9 9 0 0 0 5.636 18.364",
  "M18.364 5.636A9 9 0 0 1 18.364 18.364",
]);

export const RefreshCw = createSketchIcon("RefreshCw", [
  "M20 6A10 10 0 0 0 4 18",
  "M20 2V6H16",
  "M4 18A10 10 0 0 0 20 6",
  "M4 22V18H8",
]);

export const RotateCcw = createSketchIcon("RotateCcw", [
  "M3.34 7A10 10 0 1 1 3.34 17",
  "M3.34 2V7H8.34",
]);

export const Rss = createSketchIcon("Rss", [
  "M5 19H5.01",
  "M4 11A9 9 0 0 1 13 20",
  "M4 4A16 16 0 0 1 20 20",
]);

export const Search = createSketchIcon("Search", [
  "M11 3A8 8 0 0 1 11 19A8 8 0 0 1 11 3Z",
  "M16.65 16.65L22 22",
]);

export const Server = createSketchIcon("Server", [
  "M3 3H21V10H3Z",
  "M3 14H21V21H3Z",
  "M7 7H7.01M11 7H11.01",
  "M7 18H7.01M11 18H11.01",
]);

export const Settings = createSketchIcon("Settings", [
  "M9.469 5.046L10.264 2.152L13.736 2.152L14.531 5.046L15.127 5.293L17.736 3.808L20.192 6.264L18.707 8.873L18.954 9.469L21.848 10.264L21.848 13.736L18.954 14.531L18.707 15.127L20.192 17.736L17.736 20.192L15.127 18.707L14.531 18.954L13.736 21.848L10.264 21.848L9.469 18.954L8.873 18.707L6.264 20.192L3.808 17.736L5.293 15.127L5.046 14.531L2.152 13.736L2.152 10.264L5.046 9.469L5.293 8.873L3.808 6.264L6.264 3.808L8.873 5.293Z",
  "M12 8A4 4 0 0 1 12 16A4 4 0 0 1 12 8Z",
]);

export const Shield = createSketchIcon("Shield", [
  "M12 2L20 5V11C20 16 17 19 12 22C7 19 4 16 4 11V5Z",
]);

export const ShieldAlert = createSketchIcon("ShieldAlert", [
  "M12 2L20 5V11C20 16 17 19 12 22C7 19 4 16 4 11V5Z",
  "M12 7V13",
  "M12 17H12.01",
]);

export const ShieldCheck = createSketchIcon("ShieldCheck", [
  "M12 2L20 5V11C20 16 17 19 12 22C7 19 4 16 4 11V5Z",
  "M8 12L11 15L16 9",
]);

export const Sliders = createSketchIcon("Sliders", [
  "M5 3V9M5 13V21",
  "M3 11H7",
  "M12 3V13M12 17V21",
  "M10 15H14",
  "M19 3V6M19 10V21",
  "M17 8H21",
]);

export const SlidersHorizontal = createSketchIcon("SlidersHorizontal", [
  "M3 5H9M13 5H21",
  "M11 3V7",
  "M3 12H14M18 12H21",
  "M16 10V14",
  "M3 19H6M10 19H21",
  "M8 17V21",
]);

export const Sparkles = createSketchIcon("Sparkles", [
  "M12 2L14 7L18 9L14 11L12 16L10 11L6 9L10 7Z",
  "M19 2L20 4L22 5L20 6L19 8L18 6L16 5L18 4Z",
  "M6 15L7 17L9 18L7 19L6 21L5 19L3 18L5 17Z",
]);

export const Split = createSketchIcon("Split", [
  "M3 12H8",
  "M8 12C11 12 11 5 15 5H21",
  "M17 1L21 5L17 9",
  "M8 12C11 12 11 19 15 19H21",
  "M17 15L21 19L17 23",
]);

export const Square = createSketchIcon("Square", [
  "M3 3H21V21H3Z",
]);

export const Sun = createSketchIcon("Sun", [
  "M12 7A5 5 0 0 1 12 17A5 5 0 0 1 12 7Z",
  "M12 2V4M12 20V22M2 12H4M20 12H22M4.93 4.93L6.34 6.34M17.66 17.66L19.07 19.07M4.93 19.07L6.34 17.66M17.66 6.34L19.07 4.93",
]);

export const Terminal = createSketchIcon("Terminal", [
  "M4 6L10 12L4 18",
  "M12 19H20",
]);

export const Trash2 = createSketchIcon("Trash2", [
  "M3 6H21",
  "M9 6V3H15V6",
  "M5 6L6 21H18L19 6",
  "M10 10V17M14 10V17",
]);

export const X = createSketchIcon("X", [
  "M5 5L19 19",
  "M19 5L5 19",
]);

export const Zap = createSketchIcon("Zap", [
  "M13 2L3 14H11L10 22L21 10H13Z",
]);
