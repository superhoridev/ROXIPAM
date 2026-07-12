FROM php:8.3-apache

RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        mtr-tiny \
        iputils-ping \
        libzip-dev \
        libonig-dev \
        libsqlite3-dev \
        unzip \
        git \
    && rm -rf /var/lib/apt/lists/*

RUN docker-php-ext-install pdo pdo_mysql pdo_sqlite mysqli sockets \
    && docker-php-ext-enable sockets

RUN a2enmod rewrite headers
ENV APACHE_DOCUMENT_ROOT=/var/www/html/public
RUN sed -ri -e 's!/var/www/html!${APACHE_DOCUMENT_ROOT}!g' /etc/apache2/sites-available/*.conf \
    && sed -ri -e 's!/var/www/!${APACHE_DOCUMENT_ROOT}!g' /etc/apache2/apache2.conf /etc/apache2/conf-available/*.conf

COPY --from=composer:2 /usr/bin/composer /usr/bin/composer

WORKDIR /var/www/html

COPY composer.json composer.lock* ./
RUN composer install --no-dev --no-interaction --no-progress --optimize-autoloader --no-scripts || \
    composer install --no-dev --no-interaction --no-progress --optimize-autoloader

COPY . .

RUN mkdir -p storage/cache storage/logs public/uploads/branding \
    && chown -R www-data:www-data storage public/uploads

EXPOSE 80
