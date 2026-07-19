const express = require('express');

const {
  listUsers,
  getUser,
  createUser,
  updateUser,
  deleteUser,
  resetUserPassword,
  VALID_ROLES
} = require('../services/userStore');

const router = express.Router();

function getActor(req) {
  return req.user?.username || req.authUser?.username || 'system';
}

function sendSuccess(res, payload = {}) {
  return res.json({
    success: true,
    ...payload
  });
}

function sendError(res, status, message, extra = {}) {
  return res.status(status).json({
    success: false,
    error: message,
    message,
    ...extra
  });
}

function validateRole(role) {
  if (role === undefined || role === null || role === '') {
    return true;
  }

  return VALID_ROLES.includes(String(role).toLowerCase());
}

router.get('/', (req, res) => {
  try {
    const users = listUsers();

    return sendSuccess(res, {
      users,
      count: users.length
    });
  } catch (error) {
    return sendError(res, 500, error.message || 'Could not load users.');
  }
});

router.get('/:username', (req, res) => {
  try {
    const username = req.params.username;
    const user = getUser(username);

    if (!user) {
      return sendError(res, 404, 'User not found.');
    }

    const {
      password,
      passwordHash,
      passwordSalt,
      ...safeUser
    } = user;

    return sendSuccess(res, {
      user: safeUser
    });
  } catch (error) {
    return sendError(res, 500, error.message || 'Could not load user.');
  }
});

router.post('/', (req, res) => {
  try {
    const {
      username,
      name,
      role,
      password,
      isActive
    } = req.body || {};

    if (!username) {
      return sendError(res, 400, 'Username is required.');
    }

    if (!password) {
      return sendError(res, 400, 'Password is required.');
    }

    if (!validateRole(role)) {
      return sendError(res, 400, 'Invalid role.', {
        validRoles: VALID_ROLES
      });
    }

    const user = createUser({
      username,
      name,
      role,
      password,
      isActive
    });

    return sendSuccess(res, {
      message: 'User created successfully.',
      user
    });
  } catch (error) {
    const message = error.message || 'Could not create user.';
    const status = message.includes('already exists') ? 409 : 400;

    return sendError(res, status, message);
  }
});

router.put('/:username', (req, res) => {
  try {
    const username = req.params.username;
    const {
      name,
      role,
      isActive,
      password,
      newPassword
    } = req.body || {};

    if (!validateRole(role)) {
      return sendError(res, 400, 'Invalid role.', {
        validRoles: VALID_ROLES
      });
    }

    const user = updateUser(username, {
      name,
      role,
      isActive,
      password,
      newPassword,
      updatedBy: getActor(req)
    });

    return sendSuccess(res, {
      message: 'User updated successfully.',
      user
    });
  } catch (error) {
    const message = error.message || 'Could not update user.';
    const status = message.includes('not found') ? 404 : 400;

    return sendError(res, status, message);
  }
});

router.patch('/:username', (req, res) => {
  try {
    const username = req.params.username;
    const {
      name,
      role,
      isActive,
      password,
      newPassword
    } = req.body || {};

    if (!validateRole(role)) {
      return sendError(res, 400, 'Invalid role.', {
        validRoles: VALID_ROLES
      });
    }

    const user = updateUser(username, {
      name,
      role,
      isActive,
      password,
      newPassword,
      updatedBy: getActor(req)
    });

    return sendSuccess(res, {
      message: 'User updated successfully.',
      user
    });
  } catch (error) {
    const message = error.message || 'Could not update user.';
    const status = message.includes('not found') ? 404 : 400;

    return sendError(res, status, message);
  }
});

router.post('/:username/reset-password', (req, res) => {
  try {
    const username = req.params.username;
    const password =
      req.body?.newPassword ||
      req.body?.password ||
      req.body?.temporaryPassword;

    if (!password) {
      return sendError(res, 400, 'New password is required.');
    }

    const user = resetUserPassword(username, password);

    return sendSuccess(res, {
      message: 'Password reset successfully.',
      user
    });
  } catch (error) {
    const message = error.message || 'Could not reset password.';
    const status = message.includes('not found') ? 404 : 400;

    return sendError(res, status, message);
  }
});

router.post('/:username/password', (req, res) => {
  try {
    const username = req.params.username;
    const password =
      req.body?.newPassword ||
      req.body?.password ||
      req.body?.temporaryPassword;

    if (!password) {
      return sendError(res, 400, 'New password is required.');
    }

    const user = resetUserPassword(username, password);

    return sendSuccess(res, {
      message: 'Password changed successfully.',
      user
    });
  } catch (error) {
    const message = error.message || 'Could not change password.';
    const status = message.includes('not found') ? 404 : 400;

    return sendError(res, status, message);
  }
});

router.delete('/:username', (req, res) => {
  try {
    const username = req.params.username;
    const user = deleteUser(username);

    return sendSuccess(res, {
      message: 'User deleted successfully.',
      user
    });
  } catch (error) {
    const message = error.message || 'Could not delete user.';
    const status = message.includes('not found') ? 404 : 400;

    return sendError(res, status, message);
  }
});

module.exports = router;