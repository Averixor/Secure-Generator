using SecureGenerator.Core.Model;

namespace SecureGenerator.Core.Generate;

public static class PresetMatcher
{
    public static GeneratorPreset? Find(IEnumerable<GeneratorPreset> presets, string? domain)
    {
        if (string.IsNullOrWhiteSpace(domain))
        {
            return null;
        }

        string host = domain.Trim().ToLowerInvariant();
        foreach (GeneratorPreset preset in presets)
        {
            if (string.IsNullOrWhiteSpace(preset.DomainPattern))
            {
                continue;
            }

            string pattern = preset.DomainPattern.Trim().ToLowerInvariant();
            if (pattern.StartsWith("*.", StringComparison.Ordinal))
            {
                string suffix = pattern[1..];
                if (host.EndsWith(suffix, StringComparison.Ordinal) || host == pattern[2..])
                {
                    return preset;
                }
            }
            else if (host == pattern)
            {
                return preset;
            }
        }

        return null;
    }
}
