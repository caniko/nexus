self: {
  config,
  lib,
  pkgs,
  ...
}: let
  inherit (lib) mkEnableOption mkIf mkOption types;
  cfg = config.services.nexus;
  user = "nexus";
  role = "nexus";
  postgres = lib.optionals cfg.provisionLocalDatabase ["postgresql-setup.service"];
  common = {
    User = user;
    Group = user;
    ProtectSystem = "strict";
    ProtectHome = true;
    NoNewPrivileges = true;
    PrivateTmp = true;
    PrivateDevices = true;
    ProtectKernelTunables = true;
    ProtectKernelModules = true;
    ProtectKernelLogs = true;
    ProtectControlGroups = true;
    RestrictAddressFamilies = ["AF_UNIX" "AF_INET" "AF_INET6"];
    RestrictNamespaces = true;
    LockPersonality = true;
    CapabilityBoundingSet = "";
    UMask = "0077";
  };
  dbEnv = {NEXUS_DATABASE_URL = cfg.databaseUrl;} // lib.optionalAttrs cfg.provisionLocalDatabase {PGUSER = role;};
  credentialType = types.addCheck types.str (v: lib.hasPrefix "/" v && !(lib.hasPrefix builtins.storeDir v));
  toml = pkgs.formats.toml {};
  configFile = toml.generate "nexus.toml" cfg.settings;
  hasSettings = cfg.settings != {};
  publicUrl =
    if cfg.publicUrl != null
    then cfg.publicUrl
    else cfg.settings.site.public_origin or null;
  oidcIssuer =
    if cfg.oidcIssuer != null
    then cfg.oidcIssuer
    else cfg.settings.auth.oidc_issuer or null;
  nonEmptyString = value: builtins.isString value && value != "";
  pathParts = path: lib.filter (part: part != "" && part != ".") (lib.splitString "/" path);
  normalizePath = path: "/" + lib.concatStringsSep "/" (pathParts path);
  storeParts = pathParts builtins.storeDir;
  isInStore = parts: lib.length parts >= lib.length storeParts && lib.take (lib.length storeParts) parts == storeParts;
  isStrictPrefix = a: b: lib.length a < lib.length b && lib.take (lib.length a) b == a;
  validPathChars = path: builtins.match ".*[[:space:][:cntrl:]\"'\\\\%].*" path == null;
  isReservedComponent = part:
    part
    == ".nexus-reconcile.lock"
    || (lib.hasPrefix ".nexus-token-" part && lib.hasSuffix ".tmp" part);
  isSandboxHidden = parts:
    parts
    != []
    && (
      lib.elem (lib.head parts) ["tmp" "home" "root"]
      || lib.take 2 parts == ["var" "tmp"]
      || lib.take 2 parts == ["run" "user"]
    );
  tokenPartLists = lib.mapAttrsToList (_: t: pathParts t.outputPath) cfg.workloadTokens;
  tokenParents = lib.unique (lib.concatMap (
      parts:
        lib.optional (
          lib.length parts
          >= 2
          && !(lib.elem ".." parts)
          && lib.all validPathChars parts
          && !(lib.any isReservedComponent parts)
          && !(isSandboxHidden parts)
        ) ("/" + lib.concatStringsSep "/" (lib.init parts))
    )
    tokenPartLists);
  reservedRoutes = ["healthz" "readyz" "admin" "auth" "api" "principals" "tokens" "method" "fonts" "pilots"];
  effectiveTracks =
    if (cfg.settings.tracks or []) == []
    then [
      {
        id = "reviews";
        enabled = true;
      }
      {
        id = "audits";
        enabled = true;
      }
    ]
    else cfg.settings.tracks;
  tokenSpec = pkgs.writeText "nexus-workload-tokens.json" (builtins.toJSON {
    tokens =
      lib.mapAttrsToList (name: t: {
        inherit name;
        inherit (t) tracks subjects group mode;
        ttl_days = t.ttlDays;
        rotate_before_days = t.rotateBeforeDays;
        output_path = normalizePath t.outputPath;
      })
      cfg.workloadTokens;
  });
  tokenService = {
    environment =
      dbEnv
      // lib.optionalAttrs hasSettings {NEXUS_CONFIG = configFile;}
      // lib.optionalAttrs (cfg.uploadScope != null) {NEXUS_UPLOAD_SCOPE = cfg.uploadScope;};
    serviceConfig =
      common
      // {
        Type = "oneshot";
        TimeoutStartSec = "2min";
        SupplementaryGroups = lib.unique (lib.filter (g: g != user) (lib.mapAttrsToList (_: t: t.group) cfg.workloadTokens));
        ReadWritePaths =
          ["-/var/lib/nexus"]
          ++ map (p: "-${p}") (lib.filter (p: p != "/var/lib/nexus" && !lib.hasPrefix "/var/lib/nexus/" p) tokenParents);
        ExecStart = "${lib.getExe cfg.package} tokens reconcile --spec ${tokenSpec}";
      };
  };
in {
  # Sonatype Nexus3 uses the same option namespace and systemd unit.
  disabledModules = ["services/web-apps/nexus.nix"];

  options.services.nexus = {
    enable = mkEnableOption "Nexus review and evidence service";
    package = lib.mkPackageOption self.packages.${pkgs.stdenv.hostPlatform.system} "nexus-server" {};
    port = mkOption {
      type = types.port;
      default = 8780;
      description = "Nexus HTTP port on IPv4 loopback.";
    };
    provisionLocalDatabase = mkOption {
      type = types.bool;
      default = true;
      description = "Create the local PostgreSQL database and peer-authenticated role.";
    };
    databaseUrl = mkOption {
      type = types.str;
      default = "postgres:///nexus?host=/run/postgresql";
      description = "Password-free PostgreSQL URI. Do not put credentials in Nix options.";
    };
    publicUrl = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Public HTTPS origin. Overrides settings.site.public_origin.";
    };
    oidcIssuer = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Exact OIDC issuer, including trailing slash. Overrides settings.auth.oidc_issuer.";
    };
    settings = mkOption {
      inherit (toml) type;
      default = {};
      description = "Nexus TOML settings, including ship_targets and accepted_peers as lists of attribute sets. Use token_file paths for shipping credentials; never put token contents here because the file is stored in the Nix store.";
    };
    otlpEndpoint = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "OTLP collector endpoint.";
    };
    rateLimitRps = mkOption {
      type = types.nullOr types.ints.positive;
      default = null;
      description = "Request rate limit in requests per second.";
    };
    rateLimitBurst = mkOption {
      type = types.nullOr types.ints.positive;
      default = null;
      description = "Maximum request burst size.";
    };
    webClientId = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Browser OIDC client ID. Overrides settings.auth.web_client_id.";
    };
    webScopes = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Space-separated OIDC scopes requested during browser login (include 'email' when using verified-email pilot memberships). Overrides settings.auth.web_scopes.";
    };
    uploadClientId = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Device-grant OIDC client ID. Overrides settings.auth.upload_client_id.";
    };
    uploadScope = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Required access-token scope. Overrides settings.auth.upload_scope.";
    };
    reviewerGroup = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Signed OIDC group for moderation. Overrides settings.auth.reviewer_group.";
    };
    pilotGroup = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Signed OIDC group or role granting scoped pilot workspace access. Overrides settings.auth.pilot_group.";
    };
    pilotBaseGroup = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Signed OIDC base membership group for Phemus users (does not grant pilot workspace access alone). Overrides settings.auth.pilot_base_group.";
    };
    adminSubjects = mkOption {
      type = types.nullOr (types.listOf (types.strMatching "[^,[:space:]]+"));
      default = null;
      description = "Overrides settings.auth.admin_subjects. An empty list explicitly removes administrator access.";
    };
    sessionKeyFile = mkOption {
      type = credentialType;
      description = "Runtime path to at least 32 random bytes.";
    };
    oidcClientSecretFile = mkOption {
      type = types.nullOr credentialType;
      default = null;
      description = "Runtime path to the optional confidential browser client secret.";
    };
    manageWorkloadTokens = mkOption {
      type = types.bool;
      default = cfg.workloadTokens != {};
      defaultText = lib.literalExpression "config.services.nexus.workloadTokens != {}";
      description = "Run authoritative workload-token reconciliation against the configured database on this host. Keep true while retiring the last declared workload token; leave false on secondary hosts sharing a database.";
    };
    workloadTokens = mkOption {
      default = {};
      description = "Managed upload credentials keyed by workload name.";
      type = types.attrsOf (types.submodule ({
        name,
        config,
        ...
      }: {
        options = {
          tracks = mkOption {
            type = types.listOf types.str;
            description = "Enabled Nexus tracks that the credential may upload to.";
          };
          subjects = mkOption {
            type = types.listOf types.str;
            default = [];
            description = "Allowed subjects. An empty list does not restrict subjects.";
          };
          ttlDays = mkOption {
            type = types.ints.between 1 365;
            default = 30;
            description = "Credential lifetime in days.";
          };
          rotateBeforeDays = mkOption {
            type = types.nullOr (types.ints.between 1 364);
            default =
              if config.ttlDays == 1
              then null
              else lib.min 7 (lib.max 1 (config.ttlDays / 3));
            defaultText = lib.literalExpression "if ttlDays == 1 then null else lib.min 7 (lib.max 1 (ttlDays / 3))";
            description = "Rotate when the remaining lifetime is at most this many days. Null uses the server default (12 hours for a one-day token).";
          };
          group = mkOption {
            type = types.str;
            default = "nexus";
            description = "Existing Unix group that owns the credential file.";
          };
          mode = mkOption {
            type = types.enum ["0400" "0440" "0600" "0640"];
            default = "0440";
            description = "Credential file permissions.";
          };
          outputPath = mkOption {
            type = types.addCheck types.str (lib.hasPrefix "/");
            default = "/var/lib/nexus/tokens/${name}";
            defaultText = lib.literalExpression ''"/var/lib/nexus/tokens/''${name}"'';
            description = "Runtime credential path. Custom parents outside the state directory must already exist, be owned by Nexus, and not be group- or world-writable.";
          };
          path = mkOption {
            type = types.str;
            readOnly = true;
            default = normalizePath config.outputPath;
            defaultText = "The normalized outputPath";
            description = "Credential path for consumers.";
          };
        };
      }));
    };
  };

  config = mkIf cfg.enable {
    assertions =
      [
        {
          assertion = nonEmptyString publicUrl;
          message = "Set services.nexus.publicUrl or services.nexus.settings.site.public_origin to a non-empty URL.";
        }
        {
          assertion = nonEmptyString oidcIssuer;
          message = "Set services.nexus.oidcIssuer or services.nexus.settings.auth.oidc_issuer to a non-empty URL.";
        }
        {
          assertion = cfg.workloadTokens == {} || cfg.manageWorkloadTokens;
          message = "services.nexus.manageWorkloadTokens must be true when services.nexus.workloadTokens is non-empty.";
        }
        {
          assertion = lib.length (lib.unique tokenPartLists) == lib.length tokenPartLists;
          message = "services.nexus.workloadTokens must use distinct output paths.";
        }
        {
          assertion = !(lib.any (a: lib.any (b: isStrictPrefix a b) tokenPartLists) tokenPartLists);
          message = "services.nexus.workloadTokens output paths must not contain one another.";
        }
        {
          assertion = lib.all (track: !(track.enabled or true) || !(lib.elem track.id reservedRoutes)) effectiveTracks;
          message = "services.nexus.settings.tracks must not use reserved route names for enabled tracks.";
        }
      ]
      ++ lib.concatLists (lib.mapAttrsToList (name: t: [
          {
            assertion = builtins.stringLength name <= 64 && builtins.match "[a-z0-9][a-z0-9._-]*" name != null;
            message = "Invalid services.nexus.workloadTokens name: ${name}.";
          }
          {
            assertion =
              t.tracks
              != []
              && lib.all (id:
                lib.any (track: track.id == id && (track.enabled or true)) effectiveTracks)
              t.tracks;
            message = "services.nexus.workloadTokens.${name}.tracks must list enabled Nexus tracks.";
          }
          {
            assertion = t.rotateBeforeDays == null || t.rotateBeforeDays < t.ttlDays;
            message = "services.nexus.workloadTokens.${name}.rotateBeforeDays must be less than ttlDays.";
          }
          {
            assertion = !(lib.elem ".." (pathParts t.outputPath));
            message = "services.nexus.workloadTokens.${name}.outputPath must not contain '..' segments.";
          }
          {
            assertion = lib.length (pathParts t.outputPath) >= 2 && !(isInStore (pathParts t.outputPath));
            message = "services.nexus.workloadTokens.${name}.outputPath must name a file in a non-root directory outside the Nix store.";
          }
          {
            assertion = validPathChars t.outputPath;
            message = "services.nexus.workloadTokens.${name}.outputPath must not contain whitespace, control characters, quotes, backslashes, or '%'.";
          }
          {
            assertion = !(lib.any isReservedComponent (pathParts t.outputPath));
            message = "services.nexus.workloadTokens.${name}.outputPath must not use reserved Nexus internal filenames.";
          }
          {
            assertion = !(isSandboxHidden (pathParts t.outputPath));
            message = "services.nexus.workloadTokens.${name}.outputPath must not be under /tmp, /var/tmp, /home, /root, or /run/user because the service runs with PrivateTmp=true and ProtectHome=true.";
          }
        ])
        cfg.workloadTokens);

    users.users.${user} = {
      isSystemUser = true;
      group = user;
    };
    users.groups.${user} = {};

    services.postgresql = mkIf cfg.provisionLocalDatabase {
      enable = lib.mkDefault true;
      ensureDatabases = [role];
      ensureUsers = [
        {
          name = role;
          ensureDBOwnership = true;
        }
      ];
      identMap = lib.mkAfter "\n${role} ${user} ${role}\n";
      authentication = lib.mkBefore "\nlocal ${role} ${role} peer map=${role}\n";
    };

    systemd.services.nexus-migrate = {
      description = "Migrate the Nexus database";
      after = postgres ++ ["network-online.target"];
      requires = postgres;
      wants = ["network-online.target"];
      before = ["nexus.service"];
      restartTriggers = [cfg.package];
      environment = dbEnv;
      serviceConfig =
        common
        // {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${lib.getExe cfg.package} db migrate";
        };
    };
    systemd.services.nexus-workload-tokens-state = mkIf cfg.manageWorkloadTokens {
      description = "Initialize Nexus workload credential state directory";
      before = ["nexus-workload-tokens.service" "nexus-workload-tokens-rotate.service"];
      unitConfig = {
        ConditionPathExists = "!/var/lib/nexus";
        ConditionPathIsSymbolicLink = "!/var/lib/nexus";
      };
      serviceConfig =
        common
        // {
          Type = "oneshot";
          TimeoutStartSec = "1min";
          StateDirectory = ["nexus"];
          StateDirectoryMode = "0711";
          RestrictAddressFamilies = "none";
          ExecStart = "${pkgs.coreutils}/bin/true";
        };
    };
    systemd.services.nexus-workload-tokens = mkIf cfg.manageWorkloadTokens (tokenService
      // {
        description = "Reconcile Nexus workload credentials";
        after = ["nexus-migrate.service" "nexus-workload-tokens-state.service"];
        requires = ["nexus-migrate.service" "nexus-workload-tokens-state.service"];
        before = ["nexus.service"];
        wantedBy = ["multi-user.target"];
        restartTriggers = [tokenSpec cfg.package] ++ lib.optional hasSettings configFile;
        serviceConfig = tokenService.serviceConfig // {RemainAfterExit = true;};
      });
    systemd.services.nexus-workload-tokens-rotate = mkIf cfg.manageWorkloadTokens (tokenService
      // {
        description = "Rotate Nexus workload credentials";
        after = ["nexus-migrate.service" "nexus-workload-tokens-state.service" "nexus-workload-tokens.service"];
        requires = ["nexus-migrate.service" "nexus-workload-tokens-state.service"];
      });
    systemd.timers.nexus-workload-tokens = mkIf cfg.manageWorkloadTokens {
      wantedBy = ["timers.target"];
      timerConfig = {
        OnCalendar = "*-*-* 00/6:00:00";
        Persistent = true;
        RandomizedDelaySec = "15m";
        Unit = "nexus-workload-tokens-rotate.service";
      };
    };
    systemd.services.nexus = {
      description = "Nexus";
      wantedBy = ["multi-user.target"];
      wants = ["network-online.target"];
      after = ["network-online.target" "nexus-migrate.service"];
      requires = ["nexus-migrate.service"];
      restartTriggers = lib.optional hasSettings configFile;
      environment =
        dbEnv
        // {
          NEXUS_LISTEN = "127.0.0.1:${toString cfg.port}";
        }
        // lib.optionalAttrs (cfg.webClientId != null) {NEXUS_WEB_CLIENT_ID = cfg.webClientId;}
        // lib.optionalAttrs (cfg.webScopes != null) {NEXUS_WEB_SCOPES = cfg.webScopes;}
        // lib.optionalAttrs (cfg.uploadClientId != null) {NEXUS_UPLOAD_CLIENT_ID = cfg.uploadClientId;}
        // lib.optionalAttrs (cfg.uploadScope != null) {NEXUS_UPLOAD_SCOPE = cfg.uploadScope;}
        // lib.optionalAttrs (cfg.reviewerGroup != null) {NEXUS_REVIEWER_GROUP = cfg.reviewerGroup;}
        // lib.optionalAttrs (cfg.pilotGroup != null) {NEXUS_PILOT_GROUP = cfg.pilotGroup;}
        // lib.optionalAttrs (cfg.pilotBaseGroup != null) {NEXUS_PILOT_BASE_GROUP = cfg.pilotBaseGroup;}
        // lib.optionalAttrs (cfg.adminSubjects != null) {NEXUS_ADMIN_SUBJECTS = lib.concatStringsSep "," cfg.adminSubjects;}
        // lib.optionalAttrs (cfg.publicUrl != null) {NEXUS_PUBLIC_URL = cfg.publicUrl;}
        // lib.optionalAttrs (cfg.oidcIssuer != null) {NEXUS_OIDC_ISSUER = cfg.oidcIssuer;}
        // lib.optionalAttrs hasSettings {NEXUS_CONFIG = configFile;}
        // lib.optionalAttrs (cfg.otlpEndpoint != null) {NEXUS_OTLP_ENDPOINT = cfg.otlpEndpoint;}
        // lib.optionalAttrs (cfg.rateLimitRps != null) {NEXUS_RATE_LIMIT_RPS = toString cfg.rateLimitRps;}
        // lib.optionalAttrs (cfg.rateLimitBurst != null) {NEXUS_RATE_LIMIT_BURST = toString cfg.rateLimitBurst;};
      serviceConfig =
        common
        // {
          ExecStart = "${lib.getExe cfg.package} serve";
          Restart = "on-failure";
          RestartSec = 5;
          LoadCredential =
            ["session_key:${cfg.sessionKeyFile}"]
            ++ lib.optional (cfg.oidcClientSecretFile != null) "oidc_client_secret:${cfg.oidcClientSecretFile}";
        };
    };
  };
}
