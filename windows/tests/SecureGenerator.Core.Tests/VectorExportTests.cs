using SecureGenerator.Core.Tools;
using Xunit;

namespace SecureGenerator.Core.Tests;

public sealed class VectorExportTests
{
    [Fact]
    public void ExportProtocolVectors()
    {
        if (!string.Equals(Environment.GetEnvironmentVariable("SG_WRITE_VECTORS"), "1", StringComparison.Ordinal))
        {
            Assert.True(File.Exists(@"D:\Projects\Secure-Generator\protocol\vectors\crypto-v1.json"));
            return;
        }

        VectorExport.Write(@"D:\Projects\Secure-Generator\protocol");
        Assert.True(File.Exists(@"D:\Projects\Secure-Generator\protocol\vectors\crypto-v1.json"));
    }
}
