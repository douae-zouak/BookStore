package com.bookstore.service;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.Set;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.bookstore.domain.ShoppingCart;
import com.bookstore.domain.User;
import com.bookstore.domain.UserPayment;
import com.bookstore.domain.UserShipping;
import com.bookstore.domain.security.Role;
import com.bookstore.domain.security.UserRole;
import com.bookstore.repository.RoleRepository;
import com.bookstore.repository.UserRepository;

@Service
public class OAuth2UserService extends DefaultOAuth2UserService {

	private static final Logger LOG = LoggerFactory.getLogger(OAuth2UserService.class);

	@Autowired
	private UserRepository userRepository;

	@Autowired
	private RoleRepository roleRepository;

	@Override
	@Transactional
	public OAuth2User loadUser(OAuth2UserRequest userRequest) throws OAuth2AuthenticationException {
		OAuth2User oauth2User = super.loadUser(userRequest);

		String email = oauth2User.getAttribute("email");
		String name = oauth2User.getAttribute("name");
		String provider = userRequest.getClientRegistration().getRegistrationId();

		LOG.info("OAuth2 login attempt for email: {} from provider: {}", email, provider);

		User user = userRepository.findByEmail(email);

		if (user == null) {
			LOG.info("Creating new user from OAuth2 authentication: {}", email);
			
			// Créer un nouveau utilisateur
			user = new User();
			user.setEmail(email);
			user.setUsername(email);

			if (name != null && name.contains(" ")) {
				String[] nameParts = name.split(" ", 2);
				user.setFirstName(nameParts[0]);
				user.setLastName(nameParts[1]);
			} else {
				user.setFirstName(name != null ? name : "");
				user.setLastName("");
			}

			user.setEnabled(true);
			user.setPassword(""); // Pas de mot de passe pour OAuth2

			// Assigner le rôle USER
			Role role = roleRepository.findByName("ROLE_USER");
			if (role == null) {
				LOG.info("Creating ROLE_USER as it doesn't exist");
				role = new Role();
				role.setName("ROLE_USER");
				roleRepository.save(role);
			}

			Set<UserRole> userRoles = new HashSet<>();
			userRoles.add(new UserRole(user, role));
			user.setUserRoles(userRoles);

			// Créer le shopping cart pour le nouvel utilisateur OAuth2
			ShoppingCart shoppingCart = new ShoppingCart();
			shoppingCart.setUser(user);
			user.setShoppingCart(shoppingCart);

			// Initialiser les listes vides pour le paiement et l'expédition
			user.setUserShippingList(new ArrayList<UserShipping>());
			user.setUserPaymentList(new ArrayList<UserPayment>());

			userRepository.save(user);
			LOG.info("Successfully created user: {}", email);
		} else {
			LOG.info("User already exists: {}", email);
		}

		return oauth2User;
	}
}