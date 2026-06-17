using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using TransportSystem.Data;
using TransportSystem.Models;
using TransportSystem.Services;
using BCrypt.Net;

namespace TransportSystem.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class AuthController : ControllerBase
    {
        private readonly AppDbContext _context;
        private readonly IConfiguration _config;
        private readonly EmailService _email;

        public AuthController(AppDbContext context, IConfiguration config, EmailService email)
        {
            _context = context;
            _config = config;
            _email = email;
        }

        [HttpPost("login")]
        public async Task<ActionResult> Login([FromBody] LoginDto dto)
        {
            var user = await _context.Users.FirstOrDefaultAsync(u => u.Email == dto.Email);
            if (user == null || !BCrypt.Net.BCrypt.Verify(dto.Password, user.PasswordHash))
                return Unauthorized(new { message = "Invalid email or password." });

            var token = GenerateToken(user);
            return Ok(new { token, user = new { user.Id, user.FullName, user.Email, user.Role, user.Phone } });
        }

        [HttpPost("register")]
        public async Task<ActionResult> Register([FromBody] RegisterDto dto)
        {
            if (await _context.Users.AnyAsync(u => u.Email == dto.Email))
                return BadRequest(new { message = "Email already exists." });

            var user = new User
            {
                FullName = dto.FullName,
                Email = dto.Email,
                PasswordHash = BCrypt.Net.BCrypt.HashPassword(dto.Password),
                Role = dto.Role,
                Phone = dto.Phone,
                CreatedAt = DateTime.SpecifyKind(DateTime.UtcNow, DateTimeKind.Utc)
            };

            _context.Users.Add(user);
            await _context.SaveChangesAsync();

            var token = GenerateToken(user);
            return Ok(new { token, user = new { user.Id, user.FullName, user.Email, user.Role, user.Phone } });
        }

        [HttpPost("forgot-password")]
        public async Task<ActionResult> ForgotPassword([FromBody] ForgotPasswordDto dto)
        {
            var user = await _context.Users.FirstOrDefaultAsync(u => u.Email == dto.Email);
            if (user == null)
                return Ok(new { message = "If that email exists, a reset link has been sent." });

            var tempPassword = "Reset" + new Random().Next(100000, 999999).ToString() + "!";
            user.PasswordHash = BCrypt.Net.BCrypt.HashPassword(tempPassword);
            await _context.SaveChangesAsync();

            var userEmailBody = $@"
                <p>Hi {user.FullName},</p>
                <p>We received a request to reset your password for your School Transport System account.</p>
                <p>Your temporary login password is:</p>
                <p style='font-size:18px;font-weight:bold;background:#f5f5f5;padding:12px 16px;border-radius:8px;display:inline-block'>{tempPassword}</p>
                <p>Please use this password to log in, then update it from your account settings.</p>
                <p>If you did not request this change, please contact your school administrator.</p>
                <p>Regards,<br/>School Transport Management System</p>
            ";
            await _email.SendEmailAsync(user.Email, user.FullName, "Your temporary login password", userEmailBody);

            var admins = await _context.Users.Where(u => u.Role == "admin").ToListAsync();
            foreach (var admin in admins)
            {
                var adminEmailBody = $@"
                    <p>Hi {admin.FullName},</p>
                    <p>A password reset was requested for the following account:</p>
                    <ul>
                        <li><b>Name:</b> {user.FullName}</li>
                        <li><b>Email:</b> {user.Email}</li>
                        <li><b>Role:</b> {user.Role}</li>
                        <li><b>Time:</b> {DateTime.UtcNow:yyyy-MM-dd HH:mm:ss} UTC</li>
                    </ul>
                    <p>A temporary password has already been sent to the user.</p>
                    <p>Regards,<br/>School Transport Management System</p>
                ";
                await _email.SendEmailAsync(admin.Email, admin.FullName, "Account password reset notice", adminEmailBody);
            }

            return Ok(new { message = "If that email exists, a reset link has been sent." });
        }

        private string GenerateToken(User user)
        {
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_config["Jwt:Key"]!));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
                new Claim(ClaimTypes.Email, user.Email),
                new Claim(ClaimTypes.Role, user.Role)
            };
            var token = new JwtSecurityToken(
                issuer: _config["Jwt:Issuer"],
                audience: _config["Jwt:Audience"],
                claims: claims,
                expires: DateTime.UtcNow.AddDays(7),
                signingCredentials: creds
            );
            return new JwtSecurityTokenHandler().WriteToken(token);
        }
    }

    public class LoginDto
    {
        public string Email { get; set; } = string.Empty;
        public string Password { get; set; } = string.Empty;
    }

    public class RegisterDto
    {
        public string FullName { get; set; } = string.Empty;
        public string Email { get; set; } = string.Empty;
        public string Password { get; set; } = string.Empty;
        public string Role { get; set; } = string.Empty;
        public string? Phone { get; set; }
    }

    public class ForgotPasswordDto
    {
        public string Email { get; set; } = string.Empty;
    }
}