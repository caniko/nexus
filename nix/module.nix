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
      type = toml.type;
      default = {};
      description = "Nexus TOML settings. Do not put secrets here because the file is stored in the Nix store.";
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
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = nonEmptyString publicUrl;
        message = "Set services.nexus.publicUrl or services.nexus.settings.site.public_origin to a non-empty URL.";
      }
      {
        assertion = nonEmptyString oidcIssuer;
        message = "Set services.nexus.oidcIssuer or services.nexus.settings.auth.oidc_issuer to a non-empty URL.";
      }
    ];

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
        // lib.optionalAttrs (cfg.uploadClientId != null) {NEXUS_UPLOAD_CLIENT_ID = cfg.uploadClientId;}
        // lib.optionalAttrs (cfg.uploadScope != null) {NEXUS_UPLOAD_SCOPE = cfg.uploadScope;}
        // lib.optionalAttrs (cfg.reviewerGroup != null) {NEXUS_REVIEWER_GROUP = cfg.reviewerGroup;}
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
