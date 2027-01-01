namespace SecureGenerator.Core.IO;

public static class AtomicFile
{
    public static void WriteAllBytes(string path, byte[] data)
    {
        string directory = Path.GetDirectoryName(path) ?? throw new InvalidOperationException("Path has no directory.");
        Directory.CreateDirectory(directory);
        string temp = Path.Combine(directory, $".{Path.GetFileName(path)}.{Guid.NewGuid():N}.tmp");
        using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        {
            stream.Write(data, 0, data.Length);
            stream.Flush(true);
        }

        if (File.Exists(path))
        {
            File.Replace(temp, path, destinationBackupFileName: null, ignoreMetadataErrors: true);
        }
        else
        {
            File.Move(temp, path);
        }
    }

    public static void WriteAllText(string path, string text)
    {
        WriteAllBytes(path, System.Text.Encoding.UTF8.GetBytes(text));
    }
}
