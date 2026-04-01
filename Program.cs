var builder = WebApplication.CreateBuilder(args);

builder.Services.AddRazorPages();
builder.Services.AddSingleton<Bouncy_Castle_and_Libsodium.Services.BouncyCastleAesGcmService>();
builder.Services.AddSingleton<Bouncy_Castle_and_Libsodium.Services.LibsodiumSecretBoxService>();

Sodium.SodiumCore.Init();

var app = builder.Build();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();

app.UseRouting();

app.UseAuthorization();

app.MapStaticAssets();
app.MapRazorPages()
   .WithStaticAssets();

app.Run();
