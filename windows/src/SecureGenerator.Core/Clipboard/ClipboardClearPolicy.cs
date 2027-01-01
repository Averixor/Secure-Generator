namespace SecureGenerator.Core.Clipboard;

public sealed class ClipboardClearDecision
{
    public required bool ShouldClear { get; init; }
    public required string Reason { get; init; }
}

public static class ClipboardClearPolicy
{
    public static ClipboardClearDecision Decide(
        bool platformCanVerifyOwnership,
        uint? sequenceAtCopy,
        uint? sequenceNow,
        string? expectedValue,
        string? currentValue)
    {
        if (!platformCanVerifyOwnership)
        {
            return new ClipboardClearDecision
            {
                ShouldClear = false,
                Reason = "Ownership cannot be verified; foreign clipboard data is left unchanged."
            };
        }

        if (sequenceAtCopy is null || sequenceNow is null)
        {
            return new ClipboardClearDecision
            {
                ShouldClear = false,
                Reason = "Clipboard sequence number is unavailable."
            };
        }

        if (sequenceAtCopy != sequenceNow)
        {
            return new ClipboardClearDecision
            {
                ShouldClear = false,
                Reason = "Clipboard sequence changed after copy."
            };
        }

        if (expectedValue is null || currentValue is null || !string.Equals(expectedValue, currentValue, StringComparison.Ordinal))
        {
            return new ClipboardClearDecision
            {
                ShouldClear = false,
                Reason = "Clipboard content no longer matches the copied value."
            };
        }

        return new ClipboardClearDecision
        {
            ShouldClear = true,
            Reason = "Clipboard still holds the value written by Secure Generator."
        };
    }
}
