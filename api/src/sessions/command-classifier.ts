/**
 * Category of an observed command line (reference section 12, command
 * categories). Decided by the API, never by the gateway shell.
 *
 *   DANGEROUS     rm -rf /, mkfs, dd of=/dev/..., chmod 777, iptables -F,
 *                 nft flush, userdel, cat /etc/shadow, curl|wget ... | sh
 *   SENSITIVE     systemctl restart/stop/..., useradd, usermod, chmod,
 *                 chown, apt/dnf install/remove, crontab -e, sudo, su, passwd
 *   SAFE          ls, cat, df, free, top, ps, journalctl and similar
 *                 read-only tools, with no redirection or pipe to a shell
 *   UNCLASSIFIED  anything else (never silently called safe)
 *
 * This is a label for review and alerting, NOT a security control: text
 * matching is easy to evade (aliases, quoting, scripts), and the line is
 * observed input, not a verified executed command.
 */
export const COMMAND_CATEGORIES = [
  'SAFE',
  'SENSITIVE',
  'DANGEROUS',
  'UNCLASSIFIED',
] as const;
export type CommandCategory = (typeof COMMAND_CATEGORIES)[number];

const DANGEROUS: readonly RegExp[] = [
  /\brm\s+(-\S+\s+)*--no-preserve-root\b/,
  /\bmkfs(\.\w+)?\b/,
  /\bdd\b.*\bof=\/dev\//,
  /\bchmod\s+(-\S+\s+)*0?777\b/,
  /\biptables\s+(-\S+\s+)*(-F|--flush)\b/,
  /\bnft\s+flush\b/,
  /\buserdel\b/,
  /\/etc\/(shadow|gshadow)\b/,
  /\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b/,
  />\s*\/dev\/(sd|nvme|vd|xvd)/,
  /:\(\)\s*\{\s*:\|:&\s*\};:/,
];

const SENSITIVE: readonly RegExp[] = [
  /\bsystemctl\s+(-\S+\s+)*(restart|stop|start|disable|enable|mask|kill|reload)\b/,
  /\b(useradd|usermod|groupadd|groupmod|groupdel|passwd|chpasswd|visudo)\b/,
  /\b(chmod|chown|chgrp|setfacl|chattr)\b/,
  /\b(apt|apt-get|dnf|yum|rpm|dpkg|snap|pip3?|npm)\s+(-\S+\s+)*(install|remove|purge|erase|-i|-e)\b/,
  /\bcrontab\s+(-\S+\s+)*-[er]\b/,
  /^\s*(sudo|su|doas)\b/,
  /\b(reboot|shutdown|poweroff|halt|init\s+[06])\b/,
  /\b(iptables|nft|ufw|firewall-cmd)\b/,
  /\b(kill|pkill|killall)\b/,
  /\b(mount|umount)\b/,
  /\bssh-keygen\b|\bauthorized_keys\b/,
];

const SAFE_TOOLS = new Set([
  'ls',
  'cat',
  'df',
  'du',
  'free',
  'top',
  'htop',
  'ps',
  'journalctl',
  'pwd',
  'whoami',
  'id',
  'hostname',
  'uptime',
  'date',
  'uname',
  'echo',
  'less',
  'more',
  'head',
  'tail',
  'grep',
  'wc',
  'ss',
  'ip',
  'w',
  'who',
  'history',
  'clear',
  'exit',
  'logout',
  'cd',
  'stat',
  'file',
  'which',
  'env',
  'printenv',
  'lsblk',
]);

/** rm with both a recursive and a force flag, in any spelling. */
function isRecursiveForceRm(line: string): boolean {
  for (const segment of line.split(/[;&|]+/)) {
    const words = segment.trim().split(/\s+/);
    const start = words[0] === 'sudo' ? 1 : 0;
    if (words[start] !== 'rm') continue;
    const flags = words
      .slice(start + 1)
      .filter((word) => word.startsWith('-'))
      .join(' ');
    const recursive = /(^|\s)-[a-zA-Z]*[rR]|--recursive\b/.test(flags);
    const force = /(^|\s)-[a-zA-Z]*f|--force\b/.test(flags);
    if (recursive && force) return true;
  }
  return false;
}

export function classifyCommand(text: string): CommandCategory {
  const line = text.trim();
  if (
    isRecursiveForceRm(line) ||
    DANGEROUS.some((pattern) => pattern.test(line))
  ) {
    return 'DANGEROUS';
  }
  if (SENSITIVE.some((pattern) => pattern.test(line))) {
    return 'SENSITIVE';
  }
  // Safe only if EVERY command of a simple pipeline is a known read-only
  // tool and nothing is redirected into a file.
  if (/[>`]|\$\(|&&|\|\||;/.test(line)) {
    return 'UNCLASSIFIED';
  }
  const tools = line
    .split('|')
    .map((part) => part.trim().split(/\s+/)[0] ?? '');
  if (tools.length > 0 && tools.every((tool) => SAFE_TOOLS.has(tool))) {
    return 'SAFE';
  }
  return 'UNCLASSIFIED';
}
