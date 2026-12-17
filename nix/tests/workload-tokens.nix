# nix eval .#checks.x86_64-linux.workload-tokens.drvPath
flake: let
  inherit (flake.inputs.nixpkgs) lib;
  evalWith = settings: tokens: overrides:
    (lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        flake.nixosModules.nexus
        {
          system.stateVersion = "26.05";
          services.nexus =
            {
              enable = true;
              publicUrl = "https://nexus.test";
              oidcIssuer = "https://oidc.test";
              sessionKeyFile = "/run/keys/nexus-session";
              uploadScope = "audit:write";
              inherit settings;
              workloadTokens = tokens;
            }
            // overrides;
        }
      ];
    }).config;
  auditTrack = {
    id = "audit";
    kind = "audit";
    title = "Audit";
    short_title = "Audit";
    description = "Audit uploads";
  };
  settings = {
    tracks = [
      auditTrack
      (auditTrack
        // {
          id = "disabled";
          enabled = false;
        })
    ];
  };
  eval = tokens: evalWith settings tokens {};
  token = {tracks = ["audit"];};
  config = eval {
    audit = token;
    internal = token // {outputPath = "/var/lib/nexus/custom/token";};
    custom =
      token
      // {
        outputPath = "/run//keys/./nexus-custom/token/";
        group = "test-uploader";
        ttlDays = 3;
      };
  };
  empty = eval {};
  retiring = evalWith settings {} {manageWorkloadTokens = true;};
  oneDay = eval {audit = token // {ttlDays = 1;};};
  builtinsToken = {audit.tracks = ["audits" "reviews"];};
  unit = config.systemd.services.nexus-workload-tokens;
  rotate = config.systemd.services.nexus-workload-tokens-rotate;
  stateUnit = config.systemd.services.nexus-workload-tokens-state;
  timer = config.systemd.timers.nexus-workload-tokens.timerConfig;
  failures = c: lib.filter (a: !a.assertion && lib.hasInfix "services.nexus" a.message) c.assertions;
  rejects = tokens: failures (eval tokens) != [];
in
  assert failures config == [];
  assert config.services.nexus.workloadTokens.audit.path == "/var/lib/nexus/tokens/audit";
  assert config.services.nexus.workloadTokens.custom.path == "/run/keys/nexus-custom/token";
  assert config.services.nexus.workloadTokens.audit.rotateBeforeDays == 7;
  assert config.services.nexus.workloadTokens.custom.rotateBeforeDays == 1;
  assert oneDay.services.nexus.workloadTokens.audit.rotateBeforeDays == null;
  assert failures (evalWith {} builtinsToken {}) == [];
  assert failures (evalWith {tracks = [];} builtinsToken {}) == [];
  assert failures (evalWith {} {audit.tracks = ["unknown"];} {}) != [];
  assert unit.serviceConfig.ProtectSystem == "strict";
  assert unit.serviceConfig.TimeoutStartSec == "2min";
  assert unit.serviceConfig.ReadWritePaths == ["-/var/lib/nexus" "-/run/keys/nexus-custom"];
  assert unit.serviceConfig.SupplementaryGroups == ["test-uploader"];
  assert !(unit.serviceConfig ? StateDirectory);
  assert !(unit.serviceConfig ? StateDirectoryMode);
  assert unit.serviceConfig.RemainAfterExit;
  assert lib.elem "nexus-migrate.service" unit.requires;
  assert lib.elem "nexus-workload-tokens-state.service" unit.requires;
  assert lib.elem "nexus-workload-tokens-state.service" unit.after;
  assert lib.elem "nexus.service" unit.before;
  assert lib.hasInfix "tokens reconcile --spec " unit.serviceConfig.ExecStart;
  assert unit.environment.NEXUS_UPLOAD_SCOPE == "audit:write";
  assert rotate.serviceConfig.TimeoutStartSec == "2min";
  assert rotate.serviceConfig.ReadWritePaths == unit.serviceConfig.ReadWritePaths;
  assert rotate.serviceConfig.SupplementaryGroups == unit.serviceConfig.SupplementaryGroups;
  assert !(rotate.serviceConfig ? StateDirectory);
  assert !(rotate.serviceConfig ? StateDirectoryMode);
  assert lib.elem "nexus-workload-tokens-state.service" rotate.requires;
  assert lib.elem "nexus-workload-tokens-state.service" rotate.after;
  assert !(rotate.serviceConfig.RemainAfterExit or false);
  assert stateUnit.unitConfig.ConditionPathExists == "!/var/lib/nexus";
  assert stateUnit.unitConfig.ConditionPathIsSymbolicLink == "!/var/lib/nexus";
  assert stateUnit.serviceConfig.TimeoutStartSec == "1min";
  assert stateUnit.serviceConfig.StateDirectory == ["nexus"];
  assert stateUnit.serviceConfig.StateDirectoryMode == "0711";
  assert stateUnit.serviceConfig.RestrictAddressFamilies == "none";
  assert timer.Unit == "nexus-workload-tokens-rotate.service";
  assert timer.OnCalendar == "*-*-* 00/6:00:00" && timer.Persistent && timer.RandomizedDelaySec == "15m";
  assert !empty.services.nexus.manageWorkloadTokens;
  assert !(empty.systemd.services ? nexus-workload-tokens);
  assert !(empty.systemd.services ? nexus-workload-tokens-rotate);
  assert !(empty.systemd.services ? nexus-workload-tokens-state);
  assert !(empty.systemd.timers ? nexus-workload-tokens);
  assert config.services.nexus.manageWorkloadTokens;
  assert failures retiring == [];
  assert retiring.systemd.services.nexus-workload-tokens.serviceConfig.RemainAfterExit;
  assert retiring.systemd.services ? nexus-workload-tokens-rotate;
  assert retiring.systemd.services ? nexus-workload-tokens-state;
  assert retiring.systemd.timers.nexus-workload-tokens.timerConfig == timer;
  assert failures (evalWith settings {audit = token;} {manageWorkloadTokens = false;}) != [];
  assert failures (evalWith {tracks = [(auditTrack // {id = "admin";})];} {} {}) != [];
  assert failures (evalWith {tracks = [(auditTrack // {id = "pilots";})];} {} {}) != [];
  assert (evalWith settings {} {
    pilotGroup = "phemus-pilot";
    pilotBaseGroup = "phemus-users";
  }).systemd.services.nexus.environment.NEXUS_PILOT_GROUP
  == "phemus-pilot";
  assert (evalWith settings {} {
    pilotGroup = "phemus-pilot";
    pilotBaseGroup = "phemus-users";
  }).systemd.services.nexus.environment.NEXUS_PILOT_BASE_GROUP
  == "phemus-users";
  assert (evalWith settings {} {
    webScopes = "openid groups email";
  }).systemd.services.nexus.environment.NEXUS_WEB_SCOPES
  == "openid groups email";
  assert rejects {Bad = token;};
  assert rejects {audit.tracks = [];};
  assert rejects {audit.tracks = ["unknown"];};
  assert rejects {audit.tracks = ["disabled"];};
  assert rejects {audit = token // {rotateBeforeDays = 30;};};
  assert !(builtins.tryEval (eval {audit = token // {rotateBeforeDays = 0;};}).services.nexus.workloadTokens.audit.rotateBeforeDays).success;
  assert rejects {
    audit =
      token
      // {
        ttlDays = 1;
        rotateBeforeDays = 1;
      };
  };
  assert rejects {audit = token // {outputPath = "/var/lib/../token";};};
  assert lib.all (outputPath: rejects {audit = token // {inherit outputPath;};})
  [
    "/var/lib/nexus team/token"
    "/var/lib/nexus\tteam/token"
    "/var/lib/nexus\"team/token"
    "/var/lib/nexus'team/token"
    "/var/lib/nexus\\team/token"
    "/var/lib/%t/token"
    "/var/lib/nexus/%n/token"
    (builtins.fromJSON ''"/var/lib/nexus\u001bteam/token"'')
  ];
  assert lib.all (outputPath: rejects {audit = token // {inherit outputPath;};})
  ["/" "/." "///" "/token" "${builtins.storeDir}/foo" "${builtins.dirOf builtins.storeDir}/./${builtins.baseNameOf builtins.storeDir}/foo"];
  assert lib.all (outputPath: let
    invalid = eval {audit = token // {inherit outputPath;};};
  in
    failures invalid != [] && invalid.systemd.services.nexus-workload-tokens.serviceConfig.ReadWritePaths == ["-/var/lib/nexus"])
  [
    "/var/lib/nexus/tokens/.nexus-reconcile.lock"
    "/var/lib/nexus/tokens/.nexus-token-abc.tmp"
    "/var/lib/nexus/tokens/.nexus-reconcile.lock/credential"
    "/var/lib/nexus/tokens/.nexus-token-abc.tmp/credential"
    "/run/keys/.nexus-reconcile.lock/credential"
    "/tmp/nexus-owned/upload"
    "/var/tmp/nexus-owned/upload"
    "/home/nexus/keys/upload"
    "/root/keys/upload"
    "/run/user/1000/upload"
  ];
  assert rejects {
    audit = token;
    child = token // {outputPath = "/var/lib/nexus/tokens/audit/child";};
  };
  assert rejects {
    audit = token;
    duplicate = token // {outputPath = "/var/lib/nexus/tokens/./audit";};
  }; true
