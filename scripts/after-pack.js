'use strict';
// Hardens the packaged executable with Electron fuses. The same binary runs as a SYSTEM service,
// so these entry points must be closed to stop malware from hijacking it to run its own code:
//   - RunAsNode / NODE_OPTIONS / --inspect: no running arbitrary scripts or attaching a debugger
//   - OnlyLoadAppFromAsar: the app code can only come from the packaged archive
const path = require('path');
const { flipFuses, FuseVersion, FuseV1Options } = require('@electron/fuses');

exports.default = async (ctx) => {
  const platform = ctx.electronPlatformName;
  const exe = platform === 'win32'
    ? path.join(ctx.appOutDir, `${ctx.packager.appInfo.productFilename}.exe`)
    : platform === 'darwin'
      ? path.join(ctx.appOutDir, `${ctx.packager.appInfo.productFilename}.app`)
      : path.join(ctx.appOutDir, ctx.packager.executableName);
  await flipFuses(exe, {
    version: FuseVersion.V1,
    resetAdHocDarwinSignature: platform === 'darwin',
    [FuseV1Options.RunAsNode]: false,
    [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,
    [FuseV1Options.EnableNodeCliInspectArguments]: false,
    [FuseV1Options.OnlyLoadAppFromAsar]: true,
  });
  console.log(`  • electron fuses applied to ${path.basename(exe)}`);
};
