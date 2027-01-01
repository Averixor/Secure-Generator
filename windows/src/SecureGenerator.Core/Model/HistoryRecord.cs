namespace SecureGenerator.Core.Model;

public enum RecordType
{
    Login,
    Password,
    Pair
}

public enum RecordOrigin
{
    Generated,
    Edited,
    Conflict
}

public sealed class HistoryRecord
{
    public required string Id { get; set; }
    public required int Version { get; set; }
    public required string CreatedAt { get; set; }
    public required string UpdatedAt { get; set; }
    public required string Type { get; set; }
    public string? Login { get; set; }
    public string? Password { get; set; }
    public string? Domain { get; set; }
    public string? Title { get; set; }
    public string? Note { get; set; }
    public required bool Tombstone { get; set; }
    public required string DeviceId { get; set; }
    public string? ConflictOf { get; set; }
    public required string Origin { get; set; }

    public HistoryRecord Clone() => new()
    {
        Id = Id,
        Version = Version,
        CreatedAt = CreatedAt,
        UpdatedAt = UpdatedAt,
        Type = Type,
        Login = Login,
        Password = Password,
        Domain = Domain,
        Title = Title,
        Note = Note,
        Tombstone = Tombstone,
        DeviceId = DeviceId,
        ConflictOf = ConflictOf,
        Origin = Origin
    };

    public string SearchBlob()
    {
        return string.Join('\n', new[]
        {
            Login, Password, Domain, Title, Note, Type, Id
        }.Where(static value => !string.IsNullOrEmpty(value)));
    }
}

public static class RecordTypeNames
{
    public static string ToWire(RecordType type) => type switch
    {
        RecordType.Login => "login",
        RecordType.Password => "password",
        RecordType.Pair => "pair",
        _ => throw new ArgumentOutOfRangeException(nameof(type), type, null)
    };

    public static RecordType Parse(string value) => value switch
    {
        "login" => RecordType.Login,
        "password" => RecordType.Password,
        "pair" => RecordType.Pair,
        _ => throw new ArgumentOutOfRangeException(nameof(value), value, null)
    };
}

public static class RecordOriginNames
{
    public static string ToWire(RecordOrigin origin) => origin switch
    {
        RecordOrigin.Generated => "generated",
        RecordOrigin.Edited => "edited",
        RecordOrigin.Conflict => "conflict",
        _ => throw new ArgumentOutOfRangeException(nameof(origin), origin, null)
    };
}
