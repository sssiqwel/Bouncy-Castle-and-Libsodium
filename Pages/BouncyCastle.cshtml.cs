using Bouncy_Castle_and_Libsodium.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Bouncy_Castle_and_Libsodium.Pages;

public class BouncyCastleModel : PageModel
{
    private readonly BouncyCastleAesGcmService _crypto;

    public BouncyCastleModel(BouncyCastleAesGcmService crypto)
    {
        _crypto = crypto;
    }

    [BindProperty]
    public string Mode { get; set; } = "encrypt";

    [BindProperty]
    public string Password { get; set; } = string.Empty;

    [BindProperty]
    public string Input { get; set; } = string.Empty;

    public string? Output { get; private set; }
    public string? Error { get; private set; }

    public void OnGet()
    {
    }

    public void OnPost()
    {
        try
        {
            if (string.IsNullOrWhiteSpace(Password))
            {
                Error = "Введите пароль.";
                return;
            }

            if (string.IsNullOrWhiteSpace(Input))
            {
                Error = "Введите данные.";
                return;
            }

            Output = Mode == "decrypt"
                ? _crypto.Decrypt(Input.Trim(), Password)
                : _crypto.Encrypt(Input, Password);
        }
        catch (Exception ex)
        {
            Error = ex.Message;
        }
    }
}

