import { execFileSync, execSync } from "node:child_process";

const quote = (arg: string): string => `"${arg.replace(/"/g, '\\"')}"`;

/**
 * Run `npm` and return its output. On Windows, `npm` is a `.cmd` file, so the command goes through
 * a shell as one string. Elsewhere there is no shell.
 */
export function npm(args: string[], cwd: string): string {
  if (process.platform === "win32") {
    return execSync(["npm", ...args.map(quote)].join(" "), {
      cwd,
      encoding: "utf8",
    });
  }
  return execFileSync("npm", args, { cwd, encoding: "utf8" });
}
