{
  pkgs,
  toolchain,
}:
pkgs.treefmt.withConfig {
  configFile = ../treefmt.toml;
  runtimeInputs = [toolchain pkgs.alejandra];
}
