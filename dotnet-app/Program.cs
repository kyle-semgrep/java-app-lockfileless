using Newtonsoft.Json;

namespace SampleApp;

public static class Program
{
    public static string Serialize(object value) => JsonConvert.SerializeObject(value);
}
