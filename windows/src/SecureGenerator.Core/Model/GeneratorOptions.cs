namespace SecureGenerator.Core.Model;

public enum GenerateMode
{
    Login,
    Password,
    Pair
}

public enum PasswordKind
{
    Characters,
    Pin,
    Passphrase
}

public enum LoginKind
{
    Words,
    Alnum,
    Custom
}

public sealed class PasswordOptions
{
    public PasswordKind Kind { get; set; } = PasswordKind.Characters;
    public int Length { get; set; } = 20;
    public bool Upper { get; set; } = true;
    public bool Lower { get; set; } = true;
    public bool Digits { get; set; } = true;
    public bool Symbols { get; set; } = true;
    public bool ExcludeAmbiguous { get; set; } = true;
    public int MinUpper { get; set; } = 1;
    public int MinLower { get; set; } = 1;
    public int MinDigits { get; set; } = 1;
    public int MinSymbols { get; set; } = 1;
    public string SymbolSet { get; set; } = "!@#$%^&*()-_=+[]{};:,.?/";
    public int PinLength { get; set; } = 6;
    public int WordCount { get; set; } = 6;
    public string WordSeparator { get; set; } = "-";
    public bool PassphraseAddNumber { get; set; } = true;
    public bool PassphraseAddSymbol { get; set; } = false;
}

public sealed class LoginOptions
{
    public bool Mixed { get; set; }
    public LoginKind Kind { get; set; } = LoginKind.Words;
    public int Length { get; set; } = 12;
    public int WordCount { get; set; } = 2;
    public string WordSeparator { get; set; } = ".";
    public bool AppendDigits { get; set; } = true;
    public int DigitCount { get; set; } = 2;
    public bool Lower { get; set; } = true;
    public bool Upper { get; set; } = false;
    public bool Digits { get; set; } = true;
    public string CustomCharset { get; set; } = "abcdefghijklmnopqrstuvwxyz0123456789";
    public string Prefix { get; set; } = "";
    public string Suffix { get; set; } = "";
}

public sealed class GeneratorPreset
{
    public required string Id { get; set; }
    public required string Name { get; set; }
    public string? DomainPattern { get; set; }
    public static GenerationRequest ForLevels(int login, int password)
    {
        static int Size(int level) => level switch { 0 => 5, 1 => 8, 2 => 10, _ => throw new ArgumentOutOfRangeException(nameof(level)) };
        return new GenerationRequest {
            Login = new LoginOptions { Mixed = true, Length = Size(login) },
            Password = MixedOptions(Size(password))
        };
    }

    internal static PasswordOptions MixedOptions(int length) => new()
    {
        Length = length, ExcludeAmbiguous = false,
        SymbolSet = new string(Enumerable.Range(33, 94).Select(i => (char)i).Where(c => !char.IsLetterOrDigit(c)).ToArray())
    };

    public GenerateMode Mode { get; set; } = GenerateMode.Pair;
    public PasswordOptions Password { get; set; } = new();
    public LoginOptions Login { get; set; } = new();
}

public sealed class GenerationRequest
{
    public static GenerationRequest ForLevels(int login, int password)
    {
        static int Size(int level) => level switch { 0 => 5, 1 => 8, 2 => 10, _ => throw new ArgumentOutOfRangeException(nameof(level)) };
        return new GenerationRequest {
            Login = new LoginOptions { Mixed = true, Length = Size(login) },
            Password = MixedOptions(Size(password))
        };
    }

    internal static PasswordOptions MixedOptions(int length) => new()
    {
        Length = length, ExcludeAmbiguous = false,
        SymbolSet = new string(Enumerable.Range(33, 94).Select(i => (char)i).Where(c => !char.IsLetterOrDigit(c)).ToArray())
    };

    public GenerateMode Mode { get; set; } = GenerateMode.Pair;
    public PasswordOptions Password { get; set; } = new();
    public LoginOptions Login { get; set; } = new();
    public string? Domain { get; set; }
    public string? Title { get; set; }
    public string? Note { get; set; }
}

public sealed class GenerationResult
{
    public required HistoryRecord Record { get; init; }
    public string? Login => Record.Login;
    public string? Password => Record.Password;
}
