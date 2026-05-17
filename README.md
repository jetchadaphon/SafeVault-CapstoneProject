# SafeVault - Capstone Project

## 📋 Project Overview

**SafeVault** is a comprehensive security-focused capstone project demonstrating secure web application development practices for the Coursera Microsoft Cybersecurity with Copilot course. This project consolidates all practical activities from Module 4, showcasing the implementation of critical security measures.

**Project Score**: 30 points  
**Deadline**: June 9, 2026, 11:59 PM

---

## 🎯 Project Objectives

This capstone project demonstrates:

1. **Input Validation & SQL Injection Prevention** (Activity 1)
2. **Authentication & Role-Based Access Control** (Activity 2)
3. **Security Vulnerability Fixes** (Activity 3)
4. **Comprehensive Security Testing** (Activity 4)
5. **Documentation & Summary** (Activity 5)

---

## 📦 Project Structure

```
CapstoneProject/
├── SafeVault/
│   ├── Activities/
│   │   ├── Activity1_InputValidation/
│   │   │   ├── InputValidator.cs
│   │   │   └── SqlInjectionPreventionService.cs
│   │   ├── Activity2_Authentication/
│   │   │   ├── AuthenticationService.cs
│   │   │   └── RoleBasedAccessControl.cs
│   │   └── Activity3_SecurityFixes/
│   │       └── SafeVaultSecurityFixes.cs
│   ├── Models/
│   ├── Services/
│   └── Controllers/
├── Tests/
│   └── SecurityTests.cs
├── Documentation/
│   └── SUBMISSION_SUMMARY.md
├── README.md
├── .gitignore
└── SafeVault.csproj
```

---

## 🔐 Security Features Implemented

### Activity 1: Input Validation & SQL Injection Prevention

#### Key Components:
- **InputValidator.cs** - Comprehensive input validation methods
- **SqlInjectionPreventionService.cs** - Safe database query execution

#### Features:
✅ Email validation using regex patterns  
✅ Strong password validation with requirements:
  - Minimum 8 characters
  - Uppercase and lowercase letters
  - Digits and special characters

✅ SQL Injection prevention using **parameterized queries**:
  ```csharp
  string query = "SELECT * FROM Users WHERE UserId = @UserId";
  command.Parameters.Add("@UserId", SqlDbType.Int).Value = userId;
  ```

✅ Input sanitization removing dangerous SQL keywords  
✅ Input length limitations to prevent buffer overflow  
✅ Username validation (alphanumeric + underscore)  

#### Vulnerable Code (Before):
```csharp
// ❌ VULNERABLE - Direct concatenation
string query = "SELECT * FROM Users WHERE Username = '" + username + "'";
// Attack: admin' OR '1'='1
```

#### Secure Code (After):
```csharp
// ✅ SECURE - Parameterized query
string query = "SELECT * FROM Users WHERE Username = @Username";
command.Parameters.Add("@Username", SqlDbType.NVarChar, 50).Value = username;
```

---

### Activity 2: Authentication & Role-Based Access Control (RBAC)

#### Key Components:
- **AuthenticationService.cs** - Secure password hashing and verification
- **RoleBasedAccessControl.cs** - Permission management system

#### Features:

**Authentication:**
✅ Password hashing using **PBKDF2** algorithm (SHA-256)  
✅ Secure random salt generation (128 bits)  
✅ 10,000 iterations for PBKDF2 for brute-force protection  
✅ Secure token generation for session management  

**RBAC System:**
✅ Four default roles: Admin, Manager, User, Guest  

| Role | Permissions |
|------|-------------|
| Admin | Full system access (CREATE, READ, UPDATE, DELETE, MANAGE_ROLES, VIEW_LOGS, EDIT_SETTINGS) |
| Manager | User management (CREATE_USER, READ_USER, UPDATE_USER, VIEW_LOGS) |
| User | Limited personal access (READ_USER, UPDATE_PROFILE, CHANGE_PASSWORD) |
| Guest | Read-only access (READ_PUBLIC) |

✅ Dynamic permission assignment  
✅ Permission verification methods  
✅ Authorization result tracking  

---

### Activity 3: Security Vulnerability Fixes

#### Key Components:
- **SafeVaultSecurityFixes.cs** - Demonstrations of vulnerability fixes

#### Vulnerabilities Fixed:

**1. SQL Injection Vulnerabilities**
- ❌ Vulnerability 1: User lookup with concatenated strings
- ✅ Fixed with parameterized queries

- ❌ Vulnerability 2: Login bypass via SQL injection
- ✅ Fixed with parameterized authentication query

- ❌ Vulnerability 3: Dynamic filtering without parameters
- ✅ Fixed with multiple parameterized conditions

**2. Cross-Site Scripting (XSS) Vulnerabilities**
- ❌ Vulnerability 4: Reflected XSS in user display
- ✅ Fixed with `HttpUtility.HtmlEncode()`

- ❌ Vulnerability 5: Stored XSS in comments
- ✅ Fixed with parameterized INSERT + HTML encoding on display

- ❌ Vulnerability 6: DOM-based XSS in search results
- ✅ Fixed with HTML encoding

- ❌ Vulnerability 7: XSS in error messages
- ✅ Fixed with encoding both user input and error descriptions

#### Example: XSS Prevention
```csharp
// ❌ VULNERABLE
string displayName = "<div>" + username + "</div>";  // Script executes!

// ✅ SECURE
string displayName = "<div>" + HttpUtility.HtmlEncode(username) + "</div>";
```

---

### Activity 4: Comprehensive Security Testing

#### Test Suite: SecurityTests.cs

**Test Coverage:**

1. **Input Validation Tests** (10 tests)
   - Email validation with valid/invalid inputs
   - Password strength validation
   - SQL keyword removal
   - Username format validation
   - Integer range validation

2. **Authentication Tests** (5 tests)
   - Password hashing produces different hashes
   - Password verification with correct password
   - Password verification with incorrect password
   - Secure token generation
   - Token uniqueness

3. **RBAC Tests** (6 tests)
   - Role assignment validation
   - Permission checking
   - Multiple permission validation
   - Role-based authorization

4. **Security Fixes Tests** (4 tests)
   - XSS prevention in user display
   - XSS prevention in search results
   - XSS prevention in error messages
   - Input type validation

5. **Integration Tests** (2 tests)
   - Full authentication flow
   - Input validation and sanitization chain
   - XSS prevention across common attack vectors

6. **Performance Tests** (2 tests)
   - Password hashing performance
   - Input validation speed

**Total Tests**: 29+ comprehensive security tests

---

## 📝 Activity Grading Criteria (30 Points Total)

### ✅ Criteria 1: Public GitHub Repository (5 Points)
- [x] Repository created and set to Public
- [x] All project files uploaded
- [x] Git commits included

### ✅ Criteria 2: Input Validation & SQL Injection Prevention (5 Points)
- [x] InputValidator.cs with comprehensive validation methods
- [x] SqlInjectionPreventionService.cs with parameterized queries
- [x] Vulnerable vs. secure code examples
- [x] Security tests covering both features

### ✅ Criteria 3: Authentication & RBAC (5 Points)
- [x] AuthenticationService.cs with PBKDF2 hashing
- [x] RoleBasedAccessControl.cs with role management
- [x] Four default roles with permissions
- [x] Permission checking and authorization logic

### ✅ Criteria 4: Security Fixes (SafeVault) (5 Points)
- [x] SafeVaultSecurityFixes.cs with 7 vulnerability fixes
- [x] SQL Injection fixes (3 examples)
- [x] XSS fixes (4 examples)
- [x] Before/after code comparisons

### ✅ Criteria 5: Security Tests (5 Points)
- [x] SecurityTests.cs with 29+ test cases
- [x] Unit tests for each security feature
- [x] Integration tests
- [x] Performance tests
- [x] Attack vector tests

### ✅ Criteria 6: Submission Summary (5 Points)
- [x] Summary of vulnerabilities found
- [x] Explanation of fixes implemented
- [x] Microsoft Copilot's role in the project
- [x] Additional documentation

---

## 🚀 How to Run the Project

### Prerequisites:
- .NET 6.0 or higher
- Visual Studio 2022 or Visual Studio Code
- SQL Server (optional, for database operations)

### Setup Instructions:

1. **Clone the repository:**
   ```bash
   git clone https://github.com/[YourUsername]/SafeVault-CapstoneProject.git
   cd SafeVault-CapstoneProject
   ```

2. **Open the project:**
   ```bash
   dotnet open SafeVault.csproj
   ```

3. **Install dependencies:**
   ```bash
   dotnet restore
   ```

4. **Run the tests:**
   ```bash
   dotnet test Tests/SecurityTests.cs
   ```

---

## 🔧 Technology Stack

- **Language**: C# (.NET Core 6.0+)
- **Testing Framework**: xUnit
- **Security Libraries**: System.Security.Cryptography
- **Database**: SQL Server (prepared)

---

## 📚 Key Security Concepts Demonstrated

### 1. **Parameterized Queries**
Prevents SQL injection by treating user input as data, never as executable code.

### 2. **Password Hashing (PBKDF2)**
- Uses SHA-256 algorithm
- 128-bit random salt per password
- 10,000 iterations for resistance against brute-force attacks

### 3. **HTML Encoding**
Prevents XSS by converting special characters to HTML entities (< becomes &lt;)

### 4. **Input Validation**
- Whitelisting approach (only allow safe characters)
- Regular expressions for format validation
- Length limitations

### 5. **Role-Based Access Control**
Fine-grained permission system ensuring users can only access resources appropriate to their role.

---

## 🛡️ Security Best Practices Implemented

✅ **Never trust user input** - Always validate and sanitize  
✅ **Use parameterized queries** - Prevent SQL injection  
✅ **Hash passwords securely** - PBKDF2 with salt  
✅ **Encode output** - Prevent XSS attacks  
✅ **Principle of Least Privilege** - RBAC system  
✅ **Comprehensive testing** - 29+ security tests  
✅ **Security documentation** - Clear before/after examples  
✅ **Code comments** - Vulnerability explanations inline  

---

## 💡 Microsoft Copilot's Role in Development

### How Copilot Helped:

1. **Code Generation**
   - Generated secure parameterized query patterns
   - Created comprehensive input validation methods
   - Generated test cases for security testing

2. **Security Review**
   - Identified SQL injection vulnerabilities
   - Suggested HTML encoding for XSS prevention
   - Recommended PBKDF2 over simpler hashing methods

3. **Debugging**
   - Helped identify edge cases in password validation
   - Suggested improvements to RBAC logic
   - Identified regex patterns for input validation

4. **Documentation**
   - Generated XML documentation comments
   - Created comprehensive test method descriptions
   - Generated README sections

5. **Best Practices**
   - Recommended parameterized queries
   - Suggested secure random token generation
   - Recommended cryptographic libraries

---

## 📊 Vulnerability Summary

| Vulnerability | Count | Status | Fix Method |
|---|---|---|---|
| SQL Injection | 3 | ✅ Fixed | Parameterized Queries |
| XSS | 4 | ✅ Fixed | HTML Encoding |
| Weak Passwords | 1 | ✅ Fixed | PBKDF2 + Requirements |
| Authorization Bypass | 1 | ✅ Fixed | RBAC System |
| **Total** | **9** | ✅ All Fixed | |

---

## 📖 Additional Resources

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [XSS Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [PBKDF2 Documentation](https://docs.microsoft.com/en-us/dotnet/api/system.security.cryptography.rfc2898derivebytes)

---

## 📞 Support & Contact

For questions or issues related to this project:
- Review the code comments for detailed explanations
- Check the SecurityTests.cs for usage examples
- Refer to the SUBMISSION_SUMMARY.md for project overview

---

## 📄 License

This project is created for educational purposes as part of the Coursera Microsoft Cybersecurity course.

---

## ✅ Submission Checklist

- [x] GitHub repository created and set to Public
- [x] All Activities 1-3 code implemented
- [x] Comprehensive security tests included (29+ tests)
- [x] README with full documentation
- [x] Submission summary prepared
- [x] Before/after code comparisons included
- [x] Microsoft Copilot's contributions documented
- [x] All files committed and pushed to GitHub

---

**Last Updated**: May 17, 2026  
**Project Status**: ✅ Complete and Ready for Submission

