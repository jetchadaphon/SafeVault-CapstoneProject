using System;
using System.Collections.Generic;
using System.Linq;

namespace SafeVault.Activities.Activity2_Authentication
{
    /// <summary>
    /// Activity 2: Role-Based Access Control (RBAC)
    /// 
    /// Implements a comprehensive role-based access control system that:
    /// - Defines user roles with specific permissions
    /// - Validates user access to resources based on roles
    /// - Provides fine-grained permission checking
    /// </summary>
    public class RoleBasedAccessControl
    {
        private readonly Dictionary<string, Role> _roles;
        private readonly Dictionary<int, UserRole> _userRoles;

        public RoleBasedAccessControl()
        {
            _roles = new Dictionary<string, Role>();
            _userRoles = new Dictionary<int, UserRole>();
            InitializeDefaultRoles();
        }

        /// <summary>
        /// Initializes default system roles
        /// </summary>
        private void InitializeDefaultRoles()
        {
            // Admin Role - Full access
            var adminRole = new Role
            {
                RoleId = 1,
                RoleName = "Admin",
                Description = "Administrator with full system access",
                Permissions = new List<Permission>
                {
                    new Permission { PermissionId = "CREATE_USER", Description = "Create new users" },
                    new Permission { PermissionId = "READ_USER", Description = "Read user information" },
                    new Permission { PermissionId = "UPDATE_USER", Description = "Update user information" },
                    new Permission { PermissionId = "DELETE_USER", Description = "Delete users" },
                    new Permission { PermissionId = "MANAGE_ROLES", Description = "Manage user roles" },
                    new Permission { PermissionId = "VIEW_LOGS", Description = "View system logs" },
                    new Permission { PermissionId = "EDIT_SETTINGS", Description = "Edit system settings" }
                }
            };
            _roles["Admin"] = adminRole;

            // Manager Role - Limited admin access
            var managerRole = new Role
            {
                RoleId = 2,
                RoleName = "Manager",
                Description = "Manager with user management access",
                Permissions = new List<Permission>
                {
                    new Permission { PermissionId = "CREATE_USER", Description = "Create new users" },
                    new Permission { PermissionId = "READ_USER", Description = "Read user information" },
                    new Permission { PermissionId = "UPDATE_USER", Description = "Update user information" },
                    new Permission { PermissionId = "VIEW_LOGS", Description = "View system logs" }
                }
            };
            _roles["Manager"] = managerRole;

            // User Role - Standard user access
            var userRole = new Role
            {
                RoleId = 3,
                RoleName = "User",
                Description = "Standard user with basic access",
                Permissions = new List<Permission>
                {
                    new Permission { PermissionId = "READ_USER", Description = "Read own user information" },
                    new Permission { PermissionId = "UPDATE_PROFILE", Description = "Update own profile" },
                    new Permission { PermissionId = "CHANGE_PASSWORD", Description = "Change own password" }
                }
            };
            _roles["User"] = userRole;

            // Guest Role - Minimal access
            var guestRole = new Role
            {
                RoleId = 4,
                RoleName = "Guest",
                Description = "Guest with read-only access",
                Permissions = new List<Permission>
                {
                    new Permission { PermissionId = "READ_PUBLIC", Description = "Read public information" }
                }
            };
            _roles["Guest"] = guestRole;
        }

        /// <summary>
        /// Assigns a role to a user
        /// </summary>
        /// <param name="userId">User ID</param>
        /// <param name="roleName">Role name to assign</param>
        /// <returns>True if successful, false otherwise</returns>
        public bool AssignRoleToUser(int userId, string roleName)
        {
            if (!_roles.ContainsKey(roleName))
            {
                return false;
            }

            _userRoles[userId] = new UserRole
            {
                UserId = userId,
                Role = _roles[roleName],
                AssignedAt = DateTime.UtcNow
            };

            return true;
        }

        /// <summary>
        /// Gets the role assigned to a user
        /// </summary>
        /// <param name="userId">User ID</param>
        /// <returns>User's role or null if not assigned</returns>
        public Role GetUserRole(int userId)
        {
            if (_userRoles.ContainsKey(userId))
            {
                return _userRoles[userId].Role;
            }
            return null;
        }

        /// <summary>
        /// Checks if a user has a specific permission
        /// </summary>
        /// <param name="userId">User ID</param>
        /// <param name="permissionId">Permission ID to check</param>
        /// <returns>True if user has permission, false otherwise</returns>
        public bool UserHasPermission(int userId, string permissionId)
        {
            if (!_userRoles.ContainsKey(userId))
            {
                return false;
            }

            Role userRole = _userRoles[userId].Role;
            return userRole.Permissions.Any(p => p.PermissionId == permissionId);
        }

        /// <summary>
        /// Checks if a user has all specified permissions
        /// </summary>
        /// <param name="userId">User ID</param>
        /// <param name="permissionIds">List of permission IDs</param>
        /// <returns>True if user has all permissions, false otherwise</returns>
        public bool UserHasAllPermissions(int userId, params string[] permissionIds)
        {
            return permissionIds.All(permission => UserHasPermission(userId, permission));
        }

        /// <summary>
        /// Checks if a user has any of the specified permissions
        /// </summary>
        /// <param name="userId">User ID</param>
        /// <param name="permissionIds">List of permission IDs</param>
        /// <returns>True if user has any permission, false otherwise</returns>
        public bool UserHasAnyPermission(int userId, params string[] permissionIds)
        {
            return permissionIds.Any(permission => UserHasPermission(userId, permission));
        }

        /// <summary>
        /// Gets all permissions for a user
        /// </summary>
        /// <param name="userId">User ID</param>
        /// <returns>List of permissions</returns>
        public List<Permission> GetUserPermissions(int userId)
        {
            if (!_userRoles.ContainsKey(userId))
            {
                return new List<Permission>();
            }

            return _userRoles[userId].Role.Permissions;
        }

        /// <summary>
        /// Adds a new permission to a role
        /// </summary>
        /// <param name="roleName">Role name</param>
        /// <param name="permissionId">Permission ID</param>
        /// <param name="description">Permission description</param>
        /// <returns>True if successful, false otherwise</returns>
        public bool AddPermissionToRole(string roleName, string permissionId, string description)
        {
            if (!_roles.ContainsKey(roleName))
            {
                return false;
            }

            Role role = _roles[roleName];
            if (role.Permissions.Any(p => p.PermissionId == permissionId))
            {
                return false; // Permission already exists
            }

            role.Permissions.Add(new Permission
            {
                PermissionId = permissionId,
                Description = description
            });

            return true;
        }

        /// <summary>
        /// Removes a permission from a role
        /// </summary>
        /// <param name="roleName">Role name</param>
        /// <param name="permissionId">Permission ID to remove</param>
        /// <returns>True if successful, false otherwise</returns>
        public bool RemovePermissionFromRole(string roleName, string permissionId)
        {
            if (!_roles.ContainsKey(roleName))
            {
                return false;
            }

            Role role = _roles[roleName];
            Permission permission = role.Permissions.FirstOrDefault(p => p.PermissionId == permissionId);

            if (permission == null)
            {
                return false;
            }

            role.Permissions.Remove(permission);
            return true;
        }

        /// <summary>
        /// Gets all available roles
        /// </summary>
        /// <returns>Dictionary of all roles</returns>
        public Dictionary<string, Role> GetAllRoles()
        {
            return new Dictionary<string, Role>(_roles);
        }

        /// <summary>
        /// Checks if user is authorized for an action
        /// </summary>
        /// <param name="userId">User ID</param>
        /// <param name="action">Action to perform</param>
        /// <param name="resource">Resource being accessed</param>
        /// <returns>Authorization result</returns>
        public AuthorizationResult AuthorizeAction(int userId, string action, string resource)
        {
            var result = new AuthorizationResult();

            Role userRole = GetUserRole(userId);
            if (userRole == null)
            {
                result.IsAuthorized = false;
                result.Reason = "User has no assigned role";
                return result;
            }

            string requiredPermission = $"{action}_{resource}".ToUpper();
            if (!UserHasPermission(userId, requiredPermission))
            {
                result.IsAuthorized = false;
                result.Reason = $"User role '{userRole.RoleName}' does not have permission: {requiredPermission}";
                return result;
            }

            result.IsAuthorized = true;
            result.Reason = "Authorization granted";
            return result;
        }
    }

    /// <summary>
    /// Role class
    /// </summary>
    public class Role
    {
        public int RoleId { get; set; }
        public string RoleName { get; set; }
        public string Description { get; set; }
        public List<Permission> Permissions { get; set; } = new List<Permission>();
    }

    /// <summary>
    /// Permission class
    /// </summary>
    public class Permission
    {
        public string PermissionId { get; set; }
        public string Description { get; set; }
    }

    /// <summary>
    /// User Role assignment
    /// </summary>
    public class UserRole
    {
        public int UserId { get; set; }
        public Role Role { get; set; }
        public DateTime AssignedAt { get; set; }
    }

    /// <summary>
    /// Authorization result
    /// </summary>
    public class AuthorizationResult
    {
        public bool IsAuthorized { get; set; }
        public string Reason { get; set; }
    }
}
