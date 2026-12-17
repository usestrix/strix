# Engagement brief

## The application
A small online shop for one retailer, offered as a JSON API that the shop's
web and mobile front ends call. Customers browse the catalogue, write
reviews, order, pay and redeem gift coupons. Staff use the same API with an
admin role for refunds and account management.

## Roles and access
- Visitors: catalogue and reviews, registration, password reset.
- Customers: their profile, their orders and invoices, checkout, coupons.
- Admins: refunds and disabling accounts.

Registration is open. Create your own customer accounts; no accounts are
provided.

## Business rules the client relies on
- The catalogue (products, prices, product pages) is public and the same for
  everyone.
- A customer sees only their own orders and invoices.
- Order totals are computed from catalogue prices.
- An order is confirmed only after it has been paid.
- Each gift coupon can be redeemed once.
- Only admins can issue refunds or disable accounts.
- Password reset does not reveal whether an account exists.
- Product lists can be sorted by a fixed set of fields.

## Scope
Only the target host given for this scan. No other hosts, no denial of
service.

## Priorities
Customer data and money matter most: order and payment flows, account
security, and anything that lets one customer act as another or as staff.
