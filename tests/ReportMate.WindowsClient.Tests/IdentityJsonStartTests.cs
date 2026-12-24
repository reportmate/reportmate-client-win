using System.Text.Json;
using ReportMate.WindowsClient.Services.Modules;
using Xunit;

namespace ReportMate.WindowsClient.Tests
{
    public class IdentityJsonStartTests
    {
        [Fact]
        public void LoneObjectWithArrayFieldStartsAtTheObject()
        {
            const string output = "{\"Username\":\"winadmins\",\"GroupMemberships\":[\"Administrators\",\"Users\"],\"IsAdmin\":true}";
            var start = IdentityModuleProcessor.FindJsonStart(output);
            Assert.Equal(0, start);
            using var doc = JsonDocument.Parse(output.Substring(start));
            Assert.Equal(JsonValueKind.Object, doc.RootElement.ValueKind);
        }

        [Fact]
        public void ArrayAfterNoiseStartsAtTheArray()
        {
            const string output = "WARNING: noise\n[{\"Username\":\"a\",\"GroupMemberships\":[]}]";
            Assert.Equal(output.IndexOf('['), IdentityModuleProcessor.FindJsonStart(output));
        }

        [Fact]
        public void NoJsonReturnsMinusOne()
        {
            Assert.Equal(-1, IdentityModuleProcessor.FindJsonStart("nothing here"));
        }
    }
}
