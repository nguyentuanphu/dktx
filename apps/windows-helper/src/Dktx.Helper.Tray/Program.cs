using System.Diagnostics;
using System.Runtime.Versioning;
using Dktx.Helper.Core;

namespace Dktx.Helper.Tray;

[SupportedOSPlatform("windows")]
internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        ApplicationConfiguration.Initialize();

        var uriArg = args.FirstOrDefault(a => a.StartsWith("dktx://", StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrWhiteSpace(uriArg))
        {
            TrayApplicationContext.HandleProtocolUriAsync(uriArg).GetAwaiter().GetResult();
            return;
        }

        var trayOnly = args.Any(a =>
            string.Equals(a, "--tray-only", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(a, "--minimized", StringComparison.OrdinalIgnoreCase));

        int? portOverride = null;
        foreach (var arg in args)
        {
            if (arg.StartsWith("--port=", StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(arg[7..], out var parsedPort) &&
                parsedPort is >= 1 and <= 65535)
            {
                portOverride = parsedPort;
            }
        }

        var mutexName = TrayApplicationContext.BuildSingleInstanceMutexName();
        using var instanceMutex = new Mutex(initiallyOwned: true, mutexName, out var createdNew);
        if (!createdNew)
        {
            if (!trayOnly)
            {
                if (TrayApplicationContext.TrySignalExistingInstanceToShow())
                {
                    return;
                }

                var config = new HelperConfigStore(HelperConfigStore.GetDefaultDataDirectory(), new DpapiSecretProtector());
                var url = config.GetDashboardUrl();
                var answer = MessageBox.Show(
                    "HVR đang chạy (biểu tượng ở góc dưới bên phải màn hình). Mở bảng điều khiển trong trình duyệt?\r\n\r\n" +
                    "HVR is already running (icon at the bottom right of the screen). Open the console in your browser?",
                    "HNMO VPS Remote (HVR)",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Information);
                if (answer == DialogResult.Yes && HelperConfigStore.IsSafeWebUrl(url))
                {
                    try
                    {
                        Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
                    }
                    catch
                    {
                        // Ignore browser launch errors if default handler fails.
                    }
                }
            }

            return;
        }

        try
        {
            using var context = new TrayApplicationContext(portOverride, openWindowOnReady: !trayOnly);
            Application.Run(context);
        }
        finally
        {
            instanceMutex.ReleaseMutex();
        }
    }
}
