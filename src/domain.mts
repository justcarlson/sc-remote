import { Data, Effect, Match, Predicate, Schema } from "effect";

export const VERSION = "0.2.3";
export const DEFAULT_CONNECT_TIMEOUT = 10;
export const FLEET_VERSION = 3;

const NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const PRIVATE_KEY_MARKERS = [
  "-----BEGIN OPENSSH PRIVATE KEY-----",
  "-----BEGIN RSA PRIVATE KEY-----",
  "-----BEGIN EC PRIVATE KEY-----",
  "-----BEGIN PRIVATE KEY-----",
] as const;
const SECRET_FIELD_PATTERN =
  /(^|_)(password|passwd|passphrase|private_key|secret|token|credential)(_|$)/i;
const ENDPOINT_PATTERN = /^(?:[A-Za-z0-9._-]+@)?(?:[A-Za-z0-9][A-Za-z0-9._-]*|\[[0-9A-Fa-f:]+\])$/;
const SCP_BACKEND_PATTERN = /^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:.+$/;

export class UserError extends Data.TaggedError("UserError")<{
  readonly message: string;
}> {}

export interface FleetTarget {
  readonly alias: string;
  readonly endpoint: string;
  readonly role: string;
  readonly platform: string;
  readonly supports_herdr: boolean;
}

export type AliasMode = "target_endpoint" | "target_name" | "inventory_ssh_target";

export interface SourceProfile {
  readonly name: string;
  readonly role: string;
  readonly detect_hostnames: ReadonlyArray<string>;
  readonly local_target: string;
  readonly direct_targets: ReadonlyArray<string>;
  readonly endpoint_overrides: Readonly<Record<string, string>>;
  readonly fallback_bastion: string;
  readonly alias_mode: string;
}

export interface FleetConfig {
  readonly targets: ReadonlyArray<FleetTarget>;
  readonly sources: Readonly<Record<string, SourceProfile>>;
}

export type FleetRoute =
  | { readonly _tag: "local"; readonly source: string; readonly target: string }
  | {
      readonly _tag: "direct";
      readonly source: string;
      readonly target: string;
      readonly endpoint: string;
    }
  | {
      readonly _tag: "broker";
      readonly source: string;
      readonly target: string;
      readonly endpoint: string;
      readonly bastion: string;
    }
  | {
      readonly _tag: "unavailable";
      readonly source: string;
      readonly target: string;
      readonly reason: string;
    };

export const SettingsFileSchema = Schema.Struct({
  backend_url: Schema.optional(Schema.Union([Schema.String, Schema.Null])),
  backend_ssh_key: Schema.optional(Schema.Union([Schema.String, Schema.Null])),
});

export const SettingsJsonSchema = Schema.fromJsonString(SettingsFileSchema);
export const UnknownJsonSchema = Schema.fromJsonString(Schema.Unknown);

export interface Settings {
  readonly backend_url: string;
  readonly backend_ssh_key: string;
}

export const EMPTY_SETTINGS: Settings = {
  backend_url: "",
  backend_ssh_key: "",
};

export const stableSortKeys = (value: unknown): unknown => {
  if (Array.isArray(value)) {
    return value.map((item) => stableSortKeys(item));
  }
  if (Predicate.isObject(value)) {
    const out: Record<string, unknown> = {};
    const keys = Object.keys(value).sort();
    for (const key of keys) {
      out[key] = stableSortKeys(value[key]);
    }
    return out;
  }
  return value;
};

export const formatJson = (value: unknown): string =>
  `${JSON.stringify(stableSortKeys(value), null, 2)}\n`;

export const reprString = (value: string): string => `'${value.replaceAll("'", "\\'")}'`;

export const validateName = (value: string, label: string): Effect.Effect<void, UserError> =>
  NAME_PATTERN.test(value)
    ? Effect.void
    : Effect.fail(
        new UserError({
          message: `invalid ${label} ${reprString(value)}; use letters, numbers, dot, underscore, or dash`,
        }),
      );

export const validateText = (value: string, label: string): Effect.Effect<void, UserError> => {
  if (value.includes("\n") || value.includes("\r") || value.includes("\0")) {
    return Effect.fail(new UserError({ message: `${label} may not contain control characters` }));
  }
  if (PRIVATE_KEY_MARKERS.some((marker) => value.includes(marker))) {
    return Effect.fail(
      new UserError({
        message: `${label} contains private-key material; credentials must remain outside sc-remote`,
      }),
    );
  }
  return Effect.void;
};

export const validateEndpoint = (
  value: string,
  label: string,
  allowEmpty = false,
): Effect.Effect<void, UserError> =>
  Effect.gen(function* () {
    yield* validateText(value, label);
    if (value.length === 0 && allowEmpty) {
      return;
    }
    if (!ENDPOINT_PATTERN.test(value)) {
      return yield* new UserError({
        message:
          `invalid ${label}; use an SSH alias, host, user@host, or bracketed IPv6 address ` +
          "without credentials or URL parameters",
      });
    }
  });

export const validateBackendUrl = (url: string): Effect.Effect<void, UserError> =>
  Effect.gen(function* () {
    yield* validateText(url, "backend URL");
    if (url.length === 0) {
      return yield* new UserError({ message: "backend URL may not be empty" });
    }
    if (url.includes("?") || url.includes("#")) {
      return yield* new UserError({
        message: "backend URL may not contain query parameters or fragments",
      });
    }
    if (url.includes("://")) {
      const parsed = URL.parse(url);
      if (parsed === null) {
        return yield* new UserError({ message: `invalid backend URL ${reprString(url)}` });
      }
      const scheme = parsed.protocol.slice(0, -1);
      if (
        parsed.password.length > 0 ||
        ((scheme === "http" || scheme === "https") && parsed.username.length > 0)
      ) {
        return yield* new UserError({
          message: "backend URL contains inline credentials; use SSH or a Git credential helper",
        });
      }
      if (scheme !== "file" && scheme !== "http" && scheme !== "https" && scheme !== "ssh") {
        return yield* new UserError({
          message: `unsupported backend URL scheme ${reprString(scheme)}`,
        });
      }
      return;
    }
    if (url.includes("@") && !SCP_BACKEND_PATTERN.test(url)) {
      return yield* new UserError({ message: "invalid SCP-style Git backend URL" });
    }
  });

export const rejectSecretMaterial = (
  value: unknown,
  path = "fleet",
): Effect.Effect<void, UserError> => {
  if (Array.isArray(value)) {
    return Effect.forEach(
      value,
      (child, index) => rejectSecretMaterial(child, `${path}[${String(index)}]`),
      { discard: true },
    );
  }
  if (Predicate.isObject(value)) {
    return Effect.forEach(
      Object.entries(value),
      ([key, child]) =>
        SECRET_FIELD_PATTERN.test(key)
          ? Effect.fail(
              new UserError({
                message: `secret-like field ${path}.${key} is not allowed in fleet state`,
              }),
            )
          : rejectSecretMaterial(child, `${path}.${key}`),
      { discard: true },
    );
  }
  if (Predicate.isString(value)) {
    return validateText(value, path);
  }
  return Effect.void;
};

export const shortHostname = (name: string): string => {
  const dot = name.indexOf(".");
  return dot === -1 ? name : name.slice(0, dot);
};

export const targetByName = (
  fleet: FleetConfig,
  name: string,
): Effect.Effect<FleetTarget, UserError> => {
  const found = fleet.targets.find((target) => target.alias === name);
  if (found !== undefined) {
    return Effect.succeed(found);
  }
  const available = fleet.targets.map((target) => target.alias).join(", ");
  return Effect.fail(
    new UserError({
      message: `unknown fleet target ${reprString(name)}; available: ${available || "(none)"}`,
    }),
  );
};

export const sourceByName = (
  fleet: FleetConfig,
  name: string,
): Effect.Effect<SourceProfile, UserError> => {
  const normalized = shortHostname(name);
  for (const source of Object.values(fleet.sources)) {
    if (
      normalized === source.name ||
      normalized === source.local_target ||
      source.detect_hostnames.includes(normalized)
    ) {
      return Effect.succeed(source);
    }
  }
  const available = Object.keys(fleet.sources).sort().join(", ");
  return Effect.fail(
    new UserError({
      message: `unknown source host ${reprString(name)}; configured sources: ${available || "(none)"}`,
    }),
  );
};

export const requireSourceExact = (
  fleet: FleetConfig,
  name: string,
): Effect.Effect<SourceProfile, UserError> => {
  const source = Object.hasOwn(fleet.sources, name) ? fleet.sources[name] : undefined;
  if (source === undefined) {
    return Effect.fail(new UserError({ message: `unknown source profile ${reprString(name)}` }));
  }
  return Effect.succeed(source);
};

export const replaceSource = (fleet: FleetConfig, source: SourceProfile): FleetConfig => ({
  targets: fleet.targets,
  sources: { ...fleet.sources, [source.name]: source },
});

export const directEndpoint = (
  source: SourceProfile,
  target: FleetTarget,
): Effect.Effect<string, UserError> => {
  const override = Object.hasOwn(source.endpoint_overrides, target.alias)
    ? source.endpoint_overrides[target.alias]
    : undefined;
  if (override !== undefined) {
    return Effect.succeed(override);
  }
  if (source.alias_mode === "target_name") {
    return Effect.succeed(target.alias);
  }
  if (source.alias_mode === "target_endpoint" || source.alias_mode === "inventory_ssh_target") {
    return Effect.succeed(target.endpoint);
  }
  return Effect.fail(
    new UserError({
      message: `source ${reprString(source.name)} has unsupported alias mode ${reprString(source.alias_mode)}`,
    }),
  );
};

export const routeFor = (
  fleet: FleetConfig,
  sourceName: string,
  targetName: string,
): Effect.Effect<FleetRoute, UserError> =>
  Effect.gen(function* () {
    const source = yield* sourceByName(fleet, sourceName);
    const target = yield* targetByName(fleet, targetName);
    if (target.alias === source.local_target) {
      return { _tag: "local", source: source.name, target: target.alias } as const;
    }
    if (source.direct_targets.includes(target.alias)) {
      const endpoint = yield* directEndpoint(source, target);
      if (endpoint.length === 0) {
        return yield* new UserError({
          message: `target ${reprString(target.alias)} has a direct route but no endpoint`,
        });
      }
      return { _tag: "direct", source: source.name, target: target.alias, endpoint } as const;
    }
    if (source.fallback_bastion.length > 0) {
      const bastion = yield* targetByName(fleet, source.fallback_bastion);
      if (!source.direct_targets.includes(bastion.alias)) {
        return yield* new UserError({
          message: `source ${reprString(source.name)} fallback bastion ${reprString(bastion.alias)} is not directly reachable`,
        });
      }
      const endpoint = yield* directEndpoint(source, bastion);
      if (endpoint.length === 0) {
        return yield* new UserError({
          message: `fallback bastion ${reprString(bastion.alias)} has no endpoint`,
        });
      }
      return {
        _tag: "broker",
        source: source.name,
        target: target.alias,
        endpoint,
        bastion: bastion.alias,
      } as const;
    }
    return {
      _tag: "unavailable",
      source: source.name,
      target: target.alias,
      reason: `no route from ${source.name} to ${target.alias}; add a direct route or fallback bastion`,
    } as const;
  });

export const routeKind = (route: FleetRoute): "local" | "direct" | "broker" | "unavailable" =>
  Match.value(route).pipe(
    Match.tag("local", () => "local" as const),
    Match.tag("direct", () => "direct" as const),
    Match.tag("broker", () => "broker" as const),
    Match.tag("unavailable", () => "unavailable" as const),
    Match.exhaustive,
  );

export const routeEndpoint = (route: FleetRoute): string =>
  Match.value(route).pipe(
    Match.tag("local", () => ""),
    Match.tag("direct", (value) => value.endpoint),
    Match.tag("broker", (value) => value.endpoint),
    Match.tag("unavailable", () => ""),
    Match.exhaustive,
  );

export const routeRecord = (
  target: FleetTarget,
  route: FleetRoute,
): Readonly<Record<string, unknown>> =>
  Match.value(route).pipe(
    Match.tag("local", () => ({
      ...target,
      ssh_target: target.endpoint,
      route: "local",
      route_endpoint: "",
      bastion: "",
      reason: "",
    })),
    Match.tag("direct", (value) => ({
      ...target,
      ssh_target: target.endpoint,
      route: "direct",
      route_endpoint: value.endpoint,
      bastion: "",
      reason: "",
    })),
    Match.tag("broker", (value) => ({
      ...target,
      ssh_target: target.endpoint,
      route: "broker",
      route_endpoint: value.endpoint,
      bastion: value.bastion,
      reason: "",
    })),
    Match.tag("unavailable", (value) => ({
      ...target,
      ssh_target: target.endpoint,
      route: "unavailable",
      route_endpoint: "",
      bastion: "",
      reason: value.reason,
    })),
    Match.exhaustive,
  );

export const validateFleet = (fleet: FleetConfig): Effect.Effect<void, UserError> =>
  Effect.gen(function* () {
    const aliases = new Set<string>();
    for (const target of fleet.targets) {
      yield* validateName(target.alias, "host alias");
      yield* validateEndpoint(target.endpoint, `endpoint for ${target.alias}`, true);
      if (aliases.has(target.alias)) {
        return yield* new UserError({
          message: `duplicate target alias ${reprString(target.alias)}`,
        });
      }
      aliases.add(target.alias);
    }
    for (const [key, source] of Object.entries(fleet.sources)) {
      yield* validateName(key, "source name");
      if (key !== source.name) {
        return yield* new UserError({
          message: `source key ${reprString(key)} does not match profile name ${reprString(source.name)}`,
        });
      }
      yield* targetByName(fleet, source.local_target);
      for (const hostname of source.detect_hostnames) {
        yield* validateName(shortHostname(hostname), "detected hostname");
      }
      for (const alias of source.direct_targets) {
        const target = yield* targetByName(fleet, alias);
        const endpoint = yield* directEndpoint(source, target);
        if (alias !== source.local_target && endpoint.length === 0) {
          return yield* new UserError({
            message: `direct target ${reprString(alias)} from ${reprString(source.name)} has no endpoint`,
          });
        }
      }
      for (const [alias, endpoint] of Object.entries(source.endpoint_overrides)) {
        yield* targetByName(fleet, alias);
        yield* validateEndpoint(endpoint, `endpoint override for ${source.name}/${alias}`);
      }
      if (source.fallback_bastion.length > 0) {
        yield* targetByName(fleet, source.fallback_bastion);
        if (!source.direct_targets.includes(source.fallback_bastion)) {
          return yield* new UserError({
            message: `fallback bastion ${reprString(source.fallback_bastion)} must be directly reachable from ${reprString(source.name)}`,
          });
        }
      }
    }
  });

export const fleetToDict = (
  fleet: FleetConfig,
): Effect.Effect<Record<string, unknown>, UserError> =>
  Effect.gen(function* () {
    yield* validateFleet(fleet);
    const sortedTargets = [...fleet.targets].sort((left, right) =>
      left.alias.localeCompare(right.alias),
    );
    const sortedSources: Record<string, SourceProfile> = {};
    for (const key of Object.keys(fleet.sources).sort()) {
      const source = fleet.sources[key];
      if (source !== undefined) {
        sortedSources[key] = source;
      }
    }
    const data: Record<string, unknown> = {
      version: FLEET_VERSION,
      targets: sortedTargets,
      sources: sortedSources,
    };
    yield* rejectSecretMaterial(data);
    return data;
  });

const asString = (value: unknown): string => {
  if (value === null || value === undefined || value === false || value === 0 || value === "") {
    return "";
  }
  return String(value);
};

const firstString = (first: unknown, second: unknown): string => {
  const head = asString(first);
  return head.length > 0 ? head : asString(second);
};

const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  Predicate.isObject(value) && !Array.isArray(value);

export const fleetFromUnknown = (data: unknown): Effect.Effect<FleetConfig, UserError> =>
  Effect.gen(function* () {
    if (!isPlainObject(data)) {
      return yield* new UserError({ message: "fleet manifest must be a JSON object" });
    }
    yield* rejectSecretMaterial(data);
    const version = data["version"];
    if (version !== 2 && version !== FLEET_VERSION) {
      return yield* new UserError({
        message: `unsupported fleet manifest version: ${String(version)}`,
      });
    }
    const rawTargets = data["targets"] ?? [];
    if (!Array.isArray(rawTargets)) {
      return yield* new UserError({ message: "targets must be a JSON array" });
    }
    const targets: Array<FleetTarget> = [];
    for (const item of rawTargets) {
      if (!isPlainObject(item)) {
        return yield* new UserError({ message: "every target must be a JSON object" });
      }
      targets.push({
        alias: asString(item["alias"]),
        endpoint: firstString(item["endpoint"], item["ssh_target"]),
        role: asString(item["role"]),
        platform: asString(item["platform"]),
        supports_herdr: Boolean(item["supports_herdr"]),
      });
    }
    const rawSources = data["sources"] ?? {};
    if (!isPlainObject(rawSources)) {
      return yield* new UserError({ message: "sources must be a JSON object" });
    }
    const sources: Record<string, SourceProfile> = {};
    for (const [name, item] of Object.entries(rawSources)) {
      if (!isPlainObject(item)) {
        return yield* new UserError({
          message: `source ${reprString(name)} must be a JSON object`,
        });
      }
      const rawDetect = item["detect_hostnames"] ?? [];
      const rawDirect = item["direct_targets"] ?? [];
      const rawOverrides = item["endpoint_overrides"] ?? {};
      if (!Array.isArray(rawDetect) || !Array.isArray(rawDirect) || !isPlainObject(rawOverrides)) {
        return yield* new UserError({
          message: `source ${reprString(name)} has invalid route fields`,
        });
      }
      const endpointOverrides: Record<string, string> = {};
      for (const [key, value] of Object.entries(rawOverrides)) {
        endpointOverrides[key] = String(value);
      }
      const sourceName = firstString(item["name"], name);
      sources[sourceName] = {
        name: sourceName,
        role: asString(item["role"]),
        detect_hostnames: rawDetect.map((value) => String(value)),
        local_target: firstString(item["local_target"], name),
        direct_targets: rawDirect.map((value) => String(value)),
        endpoint_overrides: endpointOverrides,
        fallback_bastion: asString(item["fallback_bastion"]),
        alias_mode: firstString(item["alias_mode"], "target_endpoint"),
      };
    }
    const fleet: FleetConfig = { targets, sources };
    yield* validateFleet(fleet);
    return fleet;
  });

export const sortedUnique = (values: ReadonlyArray<string>): ReadonlyArray<string> =>
  [...new Set(values)].sort();
