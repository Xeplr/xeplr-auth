const { BaseModel } = require('@xeplr/db');

// A way in held outside this database (Google, a company's own system):
// one row per (provider, subject). See migrations/0019_google_sign_in.sql.
class UserLogin extends BaseModel {
  static get multiTenant() { return false; }
  static get tableName() { return 'userLogins'; }
  static get idColumn() { return 'id'; }

  static get jsonSchema() {
    return {
      type: 'object',
      required: ['id', 'userId', 'provider', 'subject'],
      properties: {
        id: { type: 'string', maxLength: 25 },
        userId: { type: 'string', maxLength: 25 },
        provider: { type: 'string', maxLength: 50 },
        subject: { type: 'string', maxLength: 255 },
        email: { type: ['string', 'null'], maxLength: 255 },
        linkedOn: { type: ['string', 'null'] },
        lastUsedOn: { type: ['string', 'null'] },
        isActive: { type: 'boolean' },
        recordCreatedDate: { type: ['string', 'null'] },
        recordModifiedDate: { type: ['string', 'null'] }
      }
    };
  }
}

module.exports = UserLogin;
