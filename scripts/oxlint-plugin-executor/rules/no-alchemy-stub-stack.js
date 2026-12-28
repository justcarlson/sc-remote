import {
  getCallName,
  getPropertyName,
  isDeclarationFile,
  isIdentifier,
  isTestLike,
  toRepoRelative,
  unwrapExpression,
} from "../utils.js";

const inMemoryStateMessage =
  "Do not use inMemoryState() in production Alchemy stacks (stacks/*.run.ts). Use createFleetState() with sealed Cloudflare Durable Object state. Skill: alchemy.";

const emptyProvidersMessage =
  "Do not use providers: Layer.empty in production Alchemy stacks (stacks/*.run.ts). Wire real Alchemy providers so plans and drift probes exercise live resources. Skill: alchemy.";

const isProductionStackRun = (filename) => {
  if (!filename || isDeclarationFile(filename) || isTestLike(filename)) return false;
  return /(^|\/)stacks\/[^/]+\.run\.ts$/.test(toRepoRelative(filename));
};

export default {
  meta: {
    type: "problem",
    docs: {
      description:
        "Disallow inMemoryState() and providers: Layer.empty stubs in production Alchemy stacks (**/stacks/*.run.ts).",
    },
  },
  create(context) {
    if (!isProductionStackRun(context.filename)) return {};

    const layerNamespaces = new Set(["Layer"]);
    const emptyLayerIdentifiers = new Set();

    const isEmptyLayer = (node) => {
      const expression = unwrapExpression(node);
      if (expression?.type === "Identifier") {
        return emptyLayerIdentifiers.has(expression.name);
      }
      if (expression?.type !== "MemberExpression") return false;
      const object = unwrapExpression(expression.object);
      const property = getPropertyName(expression.property);
      return (
        property === "empty" &&
        object?.type === "Identifier" &&
        layerNamespaces.has(object.name)
      );
    };

    return {
      ImportDeclaration(node) {
        const source = node.source?.value;
        if (source !== "effect/Layer") return;
        for (const specifier of node.specifiers ?? []) {
          if (
            specifier.type === "ImportNamespaceSpecifier" ||
            specifier.type === "ImportDefaultSpecifier"
          ) {
            layerNamespaces.add(specifier.local.name);
          } else if (
            specifier.type === "ImportSpecifier" &&
            isIdentifier(specifier.imported, "empty")
          ) {
            emptyLayerIdentifiers.add(specifier.local.name);
          }
        }
      },
      CallExpression(node) {
        if (getCallName(node.callee) === "inMemoryState") {
          context.report({ node, message: inMemoryStateMessage });
        }
      },
      Property(node) {
        if (getPropertyName(node.key) !== "providers") return;
        if (isEmptyLayer(node.value)) {
          context.report({ node, message: emptyProvidersMessage });
        }
      },
    };
  },
};
