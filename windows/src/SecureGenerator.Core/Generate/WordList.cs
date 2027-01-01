using System.Reflection;

namespace SecureGenerator.Core.Generate;

public sealed class WordList
{
    public IReadOnlyList<string> Words { get; }

    public WordList(IEnumerable<string> words)
    {
        Words = words
            .Select(static word => word.Trim().ToLowerInvariant())
            .Where(static word => word.Length > 0)
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        if (Words.Count < 256)
        {
            throw new InvalidOperationException("Word list must contain at least 256 unique words.");
        }
    }

    public static WordList LoadEmbedded()
    {
        Assembly assembly = typeof(WordList).Assembly;
        using Stream stream = assembly.GetManifestResourceStream("SecureGenerator.Core.english.txt")
                              ?? throw new InvalidOperationException("Embedded word list is missing.");
        using var reader = new StreamReader(stream);
        var words = new List<string>();
        while (reader.ReadLine() is { } line)
        {
            words.Add(line);
        }

        return new WordList(words);
    }
}
