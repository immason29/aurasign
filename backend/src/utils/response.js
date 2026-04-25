// src/utils/response.js

function success(res, data = {}, statusCode = 200) {
  return res.status(statusCode).json({
    success: true,
    data,
  });
}

function created(res, data = {}) {
  return success(res, data, 201);
}

function error(res, message, statusCode = 400, code = null, details = null) {
  const body = {
    success: false,
    error: {
      message,
      status: statusCode,
      ...(code && { code }),
      ...(details && { details }),
    },
  };
  return res.status(statusCode).json(body);
}

function notFound(res, resource = 'Resource') {
  return error(res, `${resource} not found`, 404, 'NOT_FOUND');
}

function unauthorized(res, msg = 'Unauthorized') {
  return error(res, msg, 401, 'UNAUTHORIZED');
}

function forbidden(res, msg = 'Forbidden') {
  return error(res, msg, 403, 'FORBIDDEN');
}

function validationError(res, details) {
  return error(res, 'Validation failed', 422, 'VALIDATION_ERROR', details);
}

module.exports = { success, created, error, notFound, unauthorized, forbidden, validationError };
