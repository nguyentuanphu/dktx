using System.Runtime.Versioning;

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
            MessageBox.Show(
                "dktx Windows Helper is already running in the system tray.",
                "dktx Helper",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return;
        }

        try
        {
            using var context = new TrayApplicationContext(portOverride);
            Application.Run(context);
        }
        finally
        {
            instanceMutex.ReleaseMutex();
        }
    }
}
