import { getStringValue, isDeclarationFile, isIdentifier, unwrapExpression } from "../utils.js";

const message =
  "Model multi-state lifecycles with Schema.TaggedUnion and exhaustive Match.valueTags or @xstate/effect.";

function member(node, name) {
  const access = unwrapExpression(node);
  if (access?.type !== "MemberExpression") return;
  if (access.computed ? getStringValue(access.property) === name : isIdentifier(access.property, name))
    return unwrapExpression(access.object);
}

function stateList(callee) {
  const set = member(callee, "has");
  if (set?.type === "NewExpression" && isIdentifier(unwrapExpression(set.callee), "Set"))
    return unwrapExpression(set.arguments[0]);
  return member(callee, "includes");
}

const logical = (node) =>
  node.type === "LogicalExpression" && (node.operator === "||" || node.operator === "&&");

function nextBranch(node) {
  const alternate = unwrapExpression(node.alternate);
  if (alternate?.type === node.type) return alternate;
  if (node.type === "ConditionalExpression") {
    const consequent = unwrapExpression(node.consequent);
    if (consequent.type === node.type) return consequent;
  }
}

export default {
  meta: { type: "problem", docs: { description: message } },
  create(context) {
    if (isDeclarationFile(context.filename)) return {};
    const visited = new WeakSet();

    function check(root) {
      if (visited.has(root) || (!logical(root) && !nextBranch(root))) return;
      const values = new Map();
      const pending = [];
      if (logical(root)) pending.push(root);
      else {
        for (let branch = root; branch; branch = nextBranch(branch)) {
          visited.add(branch);
          pending.push(branch.test);
        }
      }
      while (pending.length) {
        const node = unwrapExpression(pending.pop());
        if (logical(node)) {
          visited.add(node);
          pending.push(node.right, node.left);
        } else if (node.type === "BinaryExpression" && ["===", "!==", "==", "!="].includes(node.operator)) {
          const left = member(node.left, "state");
          const receiver = left ?? member(node.right, "state");
          const value = getStringValue(left ? node.right : node.left);
          if (!receiver || value === undefined) continue;
          const key = context.sourceCode.getTokens(receiver).map((token) => token.value).join(" ");
          if (!values.has(key)) values.set(key, new Set());
          values.get(key).add(value);
        }
      }
      if ([...values.values()].some((states) => states.size >= 3)) context.report({ node: root, message });
    }

    return {
      CallExpression(node) {
        if (!member(node.arguments[0], "state")) return;
        const list = stateList(node.callee);
        if (
          list?.type === "ArrayExpression" &&
          list.elements.filter((item) => getStringValue(item) !== undefined).length >= 2
        ) {
          context.report({ node, message });
        }
      },
      IfStatement: check,
      ConditionalExpression: check,
      LogicalExpression(node) {
        if (logical(node)) check(node);
      },
    };
  },
};
