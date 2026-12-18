import ts from "typescript";

export interface Finding {
  line: number;
  text: string;
}

/**
 * The parts of the Node.js process and the console that a function of the package must not use.
 * The host gives all host data in the context. The rules follow the services boundary test of
 * c8ctl. Any property of `console` is banned.
 */
export const BANNED_PROCESS_FIELDS: readonly string[] = [
  "env",
  "argv",
  "cwd",
  "exit",
  "exitCode",
  "stdout",
  "stderr",
];

const GLOBAL_OBJECTS = ["globalThis", "global"];

function parse(fileName: string, source: string): ts.SourceFile {
  return ts.createSourceFile(
    fileName,
    source,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TS,
  );
}

function walk(sf: ts.SourceFile, visit: (node: ts.Node) => void): void {
  const step = (node: ts.Node): void => {
    visit(node);
    ts.forEachChild(node, step);
  };
  step(sf);
}

function lineOf(sf: ts.SourceFile, node: ts.Node): number {
  return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
}

/** True for `name`, `globalThis.name` and `global.name` (also with `["name"]`). */
function isGlobalRef(expr: ts.Expression, name: string): boolean {
  if (ts.isIdentifier(expr)) {
    return expr.text === name;
  }
  if (ts.isPropertyAccessExpression(expr)) {
    return expr.name.text === name && isGlobal(expr.expression);
  }
  if (ts.isElementAccessExpression(expr)) {
    return (
      ts.isStringLiteralLike(expr.argumentExpression) &&
      expr.argumentExpression.text === name &&
      isGlobal(expr.expression)
    );
  }
  return false;
}

function isGlobal(expr: ts.Expression): boolean {
  return ts.isIdentifier(expr) && GLOBAL_OBJECTS.includes(expr.text);
}

/** The name of the accessed member, for `x.name` and `x["name"]`. */
function memberName(node: ts.Node): string | undefined {
  if (ts.isPropertyAccessExpression(node)) {
    return node.name.text;
  }
  if (
    ts.isElementAccessExpression(node) &&
    ts.isStringLiteralLike(node.argumentExpression)
  ) {
    return node.argumentExpression.text;
  }
  return undefined;
}

/**
 * Find reads of the process and the console that the package must not do:
 * `process.env` and the other banned fields (also as `process["env"]` and
 * `globalThis.process.env`), any `console.*`, the destructuring of `process` or `console`, and a load
 * of the module `node:process`, `process`, `node:console` or `console`. Comments and string literals do not count.
 */
export function findForbiddenReads(
  fileName: string,
  source: string,
): Finding[] {
  const sf = parse(fileName, source);
  const findings: Finding[] = [];
  const add = (node: ts.Node): void => {
    findings.push({ line: lineOf(sf, node), text: node.getText(sf) });
  };
  walk(sf, (node) => {
    if (
      ts.isPropertyAccessExpression(node) ||
      ts.isElementAccessExpression(node)
    ) {
      const name = memberName(node);
      if (name === undefined) {
        return;
      }
      if (isGlobalRef(node.expression, "console")) {
        add(node);
      } else if (
        isGlobalRef(node.expression, "process") &&
        BANNED_PROCESS_FIELDS.includes(name)
      ) {
        add(node);
      }
    } else if (
      ts.isVariableDeclaration(node) &&
      ts.isObjectBindingPattern(node.name) &&
      node.initializer &&
      (isGlobalRef(node.initializer, "process") ||
        isGlobalRef(node.initializer, "console"))
    ) {
      add(node);
    } else if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
      const spec = node.moduleSpecifier;
      if (
        spec &&
        ts.isStringLiteralLike(spec) &&
        /^(node:)?(process|console)$/.test(spec.text)
      ) {
        add(node);
      }
    } else if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const arg = node.arguments[0];
      const loads =
        callee.kind === ts.SyntaxKind.ImportKeyword ||
        (ts.isIdentifier(callee) && callee.text === "require");
      if (
        loads &&
        arg &&
        ts.isStringLiteralLike(arg) &&
        /^(node:)?(process|console)$/.test(arg.text)
      ) {
        add(node);
      }
    }
  });
  return findings;
}

/** Find the module specifier of each `import`, `export ... from`, `import()` and `require()`. */
export function findModuleSpecifiers(
  fileName: string,
  source: string,
): Finding[] {
  const sf = parse(fileName, source);
  const findings: Finding[] = [];
  const add = (node: ts.Node, specifier: ts.Expression | undefined): void => {
    if (specifier && ts.isStringLiteralLike(specifier)) {
      findings.push({ line: lineOf(sf, node), text: specifier.text });
    }
  };
  walk(sf, (node) => {
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
      add(node, node.moduleSpecifier);
    } else if (
      ts.isImportTypeNode(node) &&
      ts.isLiteralTypeNode(node.argument)
    ) {
      add(node, node.argument.literal as ts.Expression);
    } else if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const isImport = callee.kind === ts.SyntaxKind.ImportKeyword;
      const isRequire = ts.isIdentifier(callee) && callee.text === "require";
      if (isImport || isRequire) {
        add(node, node.arguments[0]);
      }
    }
  });
  return findings;
}
