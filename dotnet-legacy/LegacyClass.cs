using Newtonsoft.Json;

namespace Legacy
{
    public static class LegacyClass
    {
        public static string Dump(object value)
        {
            return JsonConvert.SerializeObject(value);
        }
    }
}
