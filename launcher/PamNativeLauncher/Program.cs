using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

if (args.Length != 1)
{
    Console.Error.WriteLine("Usage: PamNativeLauncher.exe <launchUrl|pamnative://...>");
    return 1;
}

var launchUrl = ResolveLaunchUrl(args[0]);
if (string.IsNullOrWhiteSpace(launchUrl))
{
    Console.Error.WriteLine("Could not resolve launch URL from protocol handler argument.");
    return 1;
}

using var http = new HttpClient
{
    Timeout = TimeSpan.FromSeconds(30),
};

NativeLaunchPayload? payload;
try
{
    payload = await http.GetFromJsonAsync<NativeLaunchPayload>(launchUrl);
}
catch (Exception ex)
{
    Console.Error.WriteLine($"Failed to retrieve launch payload: {ex.Message}");
    return 2;
}

if (payload is null)
{
    Console.Error.WriteLine("Launch payload was empty.");
    return 3;
}

if (!string.Equals(payload.Protocol, "rdp", StringComparison.OrdinalIgnoreCase))
{
    Console.Error.WriteLine($"Unsupported protocol: {payload.Protocol}");
    return 4;
}

if (string.IsNullOrWhiteSpace(payload.BrokerHost) || payload.BrokerPort <= 0 || string.IsNullOrWhiteSpace(payload.BrokerToken))
{
    Console.Error.WriteLine("Missing PAM broker information in launch payload.");
    return 5;
}

const string LoopbackHost = "127.0.0.2";
using var listener = new TcpListener(IPAddress.Parse(LoopbackHost), 0);
listener.Start(1);
var loopbackPort = ((IPEndPoint)listener.LocalEndpoint).Port;
var loopbackTarget = $"{LoopbackHost}:{loopbackPort}";
var proxiedRdpContent = RewriteRdpContent(payload.RdpContent, payload.Username, loopbackTarget);
var tempFile = Path.Combine(Path.GetTempPath(), $"pam-{payload.SessionKey}.rdp");
using var bridgeCts = new CancellationTokenSource();
var bridgeTask = RunBrokerBridgeAsync(listener, payload.BrokerHost, payload.BrokerPort, payload.BrokerToken, bridgeCts.Token);

try
{
    await File.WriteAllTextAsync(tempFile, proxiedRdpContent, Encoding.ASCII);

    RunProcessOrThrow("cmdkey.exe", [
        $"/generic:TERMSRV/{LoopbackHost}",
        $"/user:{payload.Username}",
        $"/pass:{payload.Password}",
    ]);

    var mstsc = Process.Start(new ProcessStartInfo
    {
        FileName = "mstsc.exe",
        UseShellExecute = true,
        Arguments = QuoteArgument(tempFile),
    });

    if (mstsc is null)
    {
        Console.Error.WriteLine("Failed to start mstsc.exe");
        return 6;
    }

    mstsc.WaitForExit();
    return mstsc.ExitCode;
}
finally
{
    bridgeCts.Cancel();
    listener.Stop();

    try
    {
        await bridgeTask;
    }
    catch (OperationCanceledException)
    {
    }
    catch (ObjectDisposedException)
    {
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"Bridge shutdown warning: {ex.Message}");
    }

    try
    {
        RunProcessOrThrow("cmdkey.exe", [$"/delete:TERMSRV/{LoopbackHost}"]);
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"Credential cleanup warning: {ex.Message}");
    }

    try
    {
        if (File.Exists(tempFile))
        {
            File.Delete(tempFile);
        }
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"Temp file cleanup warning: {ex.Message}");
    }
}

static async Task RunBrokerBridgeAsync(TcpListener listener, string brokerHost, int brokerPort, string brokerToken, CancellationToken cancellationToken)
{
    using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
    linkedCts.CancelAfter(TimeSpan.FromSeconds(45));

    TcpClient localClient;
    try
    {
        localClient = await listener.AcceptTcpClientAsync(linkedCts.Token);
    }
    catch (OperationCanceledException)
    {
        return;
    }

    using var _ = localClient;
    using var brokerClient = new TcpClient();
    await brokerClient.ConnectAsync(brokerHost, brokerPort, cancellationToken);

    using var localStream = localClient.GetStream();
    using var brokerStream = brokerClient.GetStream();

    var handshake = JsonSerializer.Serialize(new { brokerToken }) + "\n";
    var handshakeBytes = Encoding.UTF8.GetBytes(handshake);
    await brokerStream.WriteAsync(handshakeBytes.AsMemory(0, handshakeBytes.Length), cancellationToken);

    var upstreamTask = PumpAsync(localStream, brokerStream, cancellationToken);
    var downstreamTask = PumpAsync(brokerStream, localStream, cancellationToken);

    await Task.WhenAny(upstreamTask, downstreamTask);
    await Task.WhenAll(IgnorePipeErrors(upstreamTask), IgnorePipeErrors(downstreamTask));
}

static async Task PumpAsync(NetworkStream source, NetworkStream destination, CancellationToken cancellationToken)
{
    var buffer = new byte[64 * 1024];
    while (!cancellationToken.IsCancellationRequested)
    {
        var bytesRead = await source.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken);
        if (bytesRead <= 0)
        {
            break;
        }

        await destination.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken);
    }
}

static async Task IgnorePipeErrors(Task task)
{
    try
    {
        await task;
    }
    catch (OperationCanceledException)
    {
    }
    catch (IOException)
    {
    }
    catch (SocketException)
    {
    }
}

static string RewriteRdpContent(string rdpContent, string username, string loopbackTarget)
{
    var lines = rdpContent
        .Split(["\r\n", "\n"], StringSplitOptions.RemoveEmptyEntries)
        .Where(line => !line.StartsWith("full address:s:", StringComparison.OrdinalIgnoreCase))
        .Where(line => !line.StartsWith("prompt for credentials:i:", StringComparison.OrdinalIgnoreCase))
        .Where(line => !line.StartsWith("promptcredentialonce:i:", StringComparison.OrdinalIgnoreCase))
        .Where(line => !line.StartsWith("username:s:", StringComparison.OrdinalIgnoreCase))
        .ToList();

    lines.Insert(0, $"username:s:{username}");
    lines.Insert(0, "promptcredentialonce:i:0");
    lines.Insert(0, "prompt for credentials:i:0");
    lines.Insert(0, $"full address:s:{loopbackTarget}");

    return string.Join("\r\n", lines) + "\r\n";
}

static string ResolveLaunchUrl(string input)
{
    if (input.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
        input.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
    {
        return input;
    }

    if (input.StartsWith("pamnative://", StringComparison.OrdinalIgnoreCase))
    {
        var uri = new Uri(input);
        var query = uri.Query.TrimStart('?');
        foreach (var pair in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = pair.Split('=', 2);
            if (parts.Length == 2 && string.Equals(parts[0], "payload", StringComparison.OrdinalIgnoreCase))
            {
                return Uri.UnescapeDataString(parts[1]);
            }
        }
    }

    return string.Empty;
}

static void RunProcessOrThrow(string fileName, IEnumerable<string> arguments)
{
    var startInfo = new ProcessStartInfo
    {
        FileName = fileName,
        RedirectStandardError = true,
        RedirectStandardOutput = true,
        UseShellExecute = false,
        CreateNoWindow = true,
    };

    foreach (var argument in arguments)
    {
        startInfo.ArgumentList.Add(argument);
    }

    using var process = Process.Start(startInfo);
    if (process is null)
    {
        throw new InvalidOperationException($"Failed to start {fileName}");
    }

    process.WaitForExit();
    if (process.ExitCode != 0)
    {
        var error = process.StandardError.ReadToEnd();
        var output = process.StandardOutput.ReadToEnd();
        throw new InvalidOperationException($"{fileName} exited with code {process.ExitCode}. {error} {output}".Trim());
    }
}

static string QuoteArgument(string value)
{
    return value.Contains(' ') ? $"\"{value}\"" : value;
}

internal sealed class NativeLaunchPayload
{
    [JsonPropertyName("sessionKey")]
    public string SessionKey { get; set; } = "";

    [JsonPropertyName("protocol")]
    public string Protocol { get; set; } = "";

    [JsonPropertyName("username")]
    public string Username { get; set; } = "";

    [JsonPropertyName("password")]
    public string Password { get; set; } = "";

    [JsonPropertyName("rdpContent")]
    public string RdpContent { get; set; } = "";

    [JsonPropertyName("brokerHost")]
    public string BrokerHost { get; set; } = "";

    [JsonPropertyName("brokerPort")]
    public int BrokerPort { get; set; }

    [JsonPropertyName("brokerToken")]
    public string BrokerToken { get; set; } = "";
}
