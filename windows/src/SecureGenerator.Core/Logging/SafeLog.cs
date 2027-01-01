namespace SecureGenerator.Core.Logging;

public static class SafeLog
{
    public static event Action<string>? Written;

    public static void Info(string code, string? detail = null)
    {
        string line = detail is null ? $"{DateTimeOffset.UtcNow:O} {code}" : $"{DateTimeOffset.UtcNow:O} {code} {detail}";
        Written?.Invoke(line);
        System.Diagnostics.Debug.WriteLine(line);
    }
}
