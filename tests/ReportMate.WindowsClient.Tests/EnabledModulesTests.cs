#nullable enable
using System;
using System.Linq;
using System.Runtime.CompilerServices;
using Microsoft.Extensions.Logging.Abstractions;
using ReportMate.WindowsClient.Services;
using Xunit;

namespace ReportMate.WindowsClient.Tests
{
    /// <summary>
    /// A run with no module filter collects the enabled list, so a registered module
    /// missing from it is never collected by that run.
    /// </summary>
    public class EnabledModulesTests
    {
        // Only ModuleId is read here, so the processors need no dependencies.
        private sealed class Uninitialized : IServiceProvider
        {
            public object GetService(Type serviceType) => RuntimeHelpers.GetUninitializedObject(serviceType);
        }

        [Fact]
        public void EveryRegisteredModuleIsEnabled()
        {
            var factory = new ModuleProcessorFactory(new Uninitialized(), NullLogger<ModuleProcessorFactory>.Instance);

            var registered = factory.GetAllProcessors().Select(p => p.ModuleId).OrderBy(id => id).ToArray();
            var enabled = factory.GetEnabledProcessors().Select(p => p.ModuleId).OrderBy(id => id).ToArray();

            Assert.Contains("identity", registered);
            Assert.Equal(registered, enabled);
        }
    }
}
