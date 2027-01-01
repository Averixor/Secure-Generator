using SecureGenerator.Core.Crypto;
using SecureGenerator.Core.Model;

namespace SecureGenerator.Core.Generate;

public sealed class CredentialGenerator
{
    private const string Ambiguous = "O0Il1|";
    private readonly WordList _wordList;

    public CredentialGenerator(WordList wordList)
    {
        _wordList = wordList;
    }

    public (string? Login, string? Password, RecordType Type) Generate(GenerationRequest request)
    {
        return request.Mode switch
        {
            GenerateMode.Login => (GenerateLogin(request.Login), null, RecordType.Login),
            GenerateMode.Password => (null, GeneratePassword(request.Password), RecordType.Password),
            GenerateMode.Pair => (GenerateLogin(request.Login), GeneratePassword(request.Password), RecordType.Pair),
            _ => throw new ArgumentOutOfRangeException(nameof(request.Mode), request.Mode, null)
        };
    }

    public string GeneratePassword(PasswordOptions options)
    {
        return options.Kind switch
        {
            PasswordKind.Characters => GenerateCharacterPassword(options),
            PasswordKind.Pin => GeneratePin(options.PinLength),
            PasswordKind.Passphrase => GeneratePassphrase(options),
            _ => throw new ArgumentOutOfRangeException(nameof(options.Kind), options.Kind, null)
        };
    }

    public string GenerateLogin(LoginOptions options)
    {
        string core = options.Mixed ? GeneratePassword(GenerationRequest.MixedOptions(options.Length)) : options.Kind switch
        {
            LoginKind.Words => GenerateWordLogin(options),
            LoginKind.Alnum => GenerateCharsetLogin(options.Length, BuildAlnumCharset(options)),
            LoginKind.Custom => GenerateCharsetLogin(options.Length, DistinctChars(options.CustomCharset)),
            _ => throw new ArgumentOutOfRangeException(nameof(options.Kind), options.Kind, null)
        };

        string login = options.Prefix + core + options.Suffix;
        if (login.Length is < 1 or > 128)
        {
            throw new GeneratorException("Login length after prefix and suffix must be between 1 and 128.");
        }

        return login;
    }

    private string GenerateCharacterPassword(PasswordOptions options)
    {
        if (options.Length is < 4 or > 256)
        {
            throw new GeneratorException("Password length must be between 4 and 256.");
        }

        var classes = new List<CharClass>();
        if (options.Upper)
        {
            classes.Add(new CharClass(Filter("ABCDEFGHIJKLMNOPQRSTUVWXYZ", options.ExcludeAmbiguous), options.MinUpper, "uppercase"));
        }

        if (options.Lower)
        {
            classes.Add(new CharClass(Filter("abcdefghijklmnopqrstuvwxyz", options.ExcludeAmbiguous), options.MinLower, "lowercase"));
        }

        if (options.Digits)
        {
            classes.Add(new CharClass(Filter("0123456789", options.ExcludeAmbiguous), options.MinDigits, "digits"));
        }

        if (options.Symbols)
        {
            classes.Add(new CharClass(Filter(options.SymbolSet, options.ExcludeAmbiguous), options.MinSymbols, "symbols"));
        }

        if (classes.Count == 0)
        {
            throw new GeneratorException("Select at least one password character class.");
        }

        foreach (CharClass item in classes)
        {
            if (item.Alphabet.Count == 0)
            {
                throw new GeneratorException($"Character class '{item.Name}' is empty after filters.");
            }

            if (item.Minimum < 0)
            {
                throw new GeneratorException($"Minimum for '{item.Name}' cannot be negative.");
            }
        }

        int required = classes.Sum(static item => item.Minimum);
        if (required > options.Length)
        {
            throw new GeneratorException("Minimum character counts exceed password length.");
        }

        var chars = new List<char>(options.Length);
        foreach (CharClass item in classes)
        {
            for (int i = 0; i < item.Minimum; i++)
            {
                chars.Add(Csprng.Pick(item.Alphabet));
            }
        }

        List<char> union = classes.SelectMany(static item => item.Alphabet).Distinct().ToList();
        while (chars.Count < options.Length)
        {
            chars.Add(Csprng.Pick(union));
        }

        Csprng.Shuffle(chars);
        string password = new(chars.ToArray());
        foreach (CharClass item in classes)
        {
            int count = password.Count(ch => item.Alphabet.Contains(ch));
            if (count < item.Minimum)
            {
                throw new GeneratorException("Generated password failed constraint verification.");
            }
        }

        return password;
    }

    private static string GeneratePin(int length)
    {
        if (length is < 4 or > 32)
        {
            throw new GeneratorException("PIN length must be between 4 and 32.");
        }

        const string digits = "0123456789";
        char[] chars = new char[length];
        for (int i = 0; i < length; i++)
        {
            chars[i] = digits[Csprng.Uniform(digits.Length)];
        }

        return new string(chars);
    }

    private string GeneratePassphrase(PasswordOptions options)
    {
        if (options.WordCount is < 3 or > 12)
        {
            throw new GeneratorException("Passphrase word count must be between 3 and 12.");
        }

        var parts = new List<string>(options.WordCount);
        for (int i = 0; i < options.WordCount; i++)
        {
            parts.Add(Csprng.Pick(_wordList.Words));
        }

        string phrase = string.Join(options.WordSeparator, parts);
        if (options.PassphraseAddNumber)
        {
            phrase += Csprng.Uniform(10).ToString();
        }

        if (options.PassphraseAddSymbol)
        {
            const string symbols = "!@#$%^&*";
            phrase += symbols[Csprng.Uniform(symbols.Length)];
        }

        return phrase;
    }

    private string GenerateWordLogin(LoginOptions options)
    {
        if (options.WordCount is < 1 or > 6)
        {
            throw new GeneratorException("Login word count must be between 1 and 6.");
        }

        var parts = new List<string>(options.WordCount);
        for (int i = 0; i < options.WordCount; i++)
        {
            parts.Add(Csprng.Pick(_wordList.Words));
        }

        string login = string.Join(options.WordSeparator, parts);
        if (options.AppendDigits)
        {
            if (options.DigitCount is < 1 or > 8)
            {
                throw new GeneratorException("Login digit count must be between 1 and 8.");
            }

            for (int i = 0; i < options.DigitCount; i++)
            {
                login += Csprng.Uniform(10).ToString();
            }
        }

        return login;
    }

    private static string GenerateCharsetLogin(int length, IReadOnlyList<char> alphabet)
    {
        if (length is < 1 or > 64)
        {
            throw new GeneratorException("Login core length must be between 1 and 64.");
        }

        if (alphabet.Count == 0)
        {
            throw new GeneratorException("Login character set is empty.");
        }

        char[] chars = new char[length];
        for (int i = 0; i < length; i++)
        {
            chars[i] = Csprng.Pick(alphabet);
        }

        return new string(chars);
    }

    private static List<char> BuildAlnumCharset(LoginOptions options)
    {
        var chars = new List<char>();
        if (options.Lower)
        {
            chars.AddRange("abcdefghijklmnopqrstuvwxyz");
        }

        if (options.Upper)
        {
            chars.AddRange("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
        }

        if (options.Digits)
        {
            chars.AddRange("0123456789");
        }

        return chars.Distinct().ToList();
    }

    private static List<char> DistinctChars(string value) => value.Distinct().ToList();

    private static List<char> Filter(string source, bool excludeAmbiguous)
    {
        IEnumerable<char> chars = source.Distinct();
        if (excludeAmbiguous)
        {
            chars = chars.Where(static ch => !Ambiguous.Contains(ch));
        }

        return chars.ToList();
    }

    private sealed record CharClass(List<char> Alphabet, int Minimum, string Name);
}
